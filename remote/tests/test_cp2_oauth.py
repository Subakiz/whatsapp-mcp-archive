"""CP2 acceptance tests (OAuth AS + TOTP consent). Test names carry the AC id; (N) = negative."""
import json
import re
import sqlite3
import stat
from urllib.parse import parse_qs, urlparse

import pytest

from tests.conftest import run
from tests.cp2_helpers import BASE, REDIRECT, RESOURCE, SECRET, H
from wa_remote import admin, consent
from wa_remote.store import Store


def q(resp):
    return parse_qs(urlparse(resp.headers["location"]).query)


def rows(h, sql, args=()):
    c = sqlite3.connect(h.store.path)
    try:
        return c.execute(sql, args).fetchall()
    finally:
        c.close()


# ---- AC-10 ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("method", ["client_secret_post", "client_secret_basic"])
def test_ac10_static_client_happy_path(tmp_path, method):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client(method)
            code, state, s = await h.approve(cid)
            assert state == "st1"
            r = await h.token(cid, sec, code, s["verifier"], method=method)
            assert r.status_code == 200
            t = r.json()
            assert t["expires_in"] == 900 and t["token_type"] == "Bearer" and t["scope"] == "whatsapp.archive.read"
            assert t["refresh_token"].startswith("wrt_") and t["access_token"].startswith("wat_")
            assert "no-store" in r.headers["cache-control"]
            ok = await h.mcp(t["access_token"])
            assert ok.status_code == 200 and "tools" in ok.json()["result"]
    run(go())


def test_ac10_n_wrong_client_secret_and_no_token_without_auth(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            code, _, s = await h.approve(cid)
            r = await h.token(cid, "0" * 64, code, s["verifier"])
            assert r.status_code == 401 and r.json()["error"] == "invalid_client"
            assert (await h.mcp(None)).status_code == 401
    run(go())


def test_ac10_other_client_cannot_burn_code(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            a, asec = h.new_client()
            b, bsec = h.new_client()
            code, _, s = await h.approve(a)
            r = await h.token(b, bsec, code, s["verifier"])
            assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
            assert (await h.token(a, asec, code, s["verifier"])).status_code == 200
    run(go())


# ---- AC-11 ------------------------------------------------------------------------------------------
def test_ac11_n_bad_pkce_burns_code(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            code, _, s = await h.approve(cid)
            r = await h.token(cid, sec, code, "x" * 50)
            assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
            r = await h.token(cid, sec, code, s["verifier"])
            assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    run(go())


# ---- AC-12 ------------------------------------------------------------------------------------------
def test_ac12_n_redirect_allowlist(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            info = json.loads(rows(h, "select info_json from clients where client_id=?", (cid,))[0][0])
            assert info["redirect_uris"] == [REDIRECT]
            h.open_dcr()
            r = await h.register(redirect_uris=["https://evil.example/cb"])
            assert r.status_code == 400 and r.json()["error"] == "invalid_redirect_uri"
            r = await h.register(redirect_uris=[REDIRECT, "https://claude.ai/api/mcp/auth_callback/x"])
            assert r.status_code == 400
            s = await h.start(cid, redirect="https://evil.example/cb")
            assert s["resp"].status_code == 400 and "location" not in s["resp"].headers
            code, _, s = await h.approve(cid)
            r = await h.token(cid, sec, code, s["verifier"], redirect="https://claude.ai/other")
            assert r.status_code == 400 and r.json()["error"] == "invalid_request"
    run(go())


# ---- AC-13 ------------------------------------------------------------------------------------------
def test_ac13_n_replayed_code_revokes_tokens(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            code, _, s = await h.approve(cid)
            t = (await h.token(cid, sec, code, s["verifier"])).json()
            assert (await h.mcp(t["access_token"])).status_code == 200
            r = await h.token(cid, sec, code, s["verifier"])
            assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
            assert (await h.mcp(t["access_token"])).status_code == 401
            assert (await h.refresh(cid, sec, t["refresh_token"])).status_code == 400
    run(go())


# ---- AC-14 / AC-15 / AC-16 ----------------------------------------------------------------------------
def test_ac14_n_replayed_refresh_revokes_family(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            t1 = await h.flow(cid, sec)
            t2 = (await h.refresh(cid, sec, t1["refresh_token"])).json()
            h.clock.advance(31)
            r = await h.refresh(cid, sec, t1["refresh_token"])
            assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
            assert (await h.refresh(cid, sec, t2["refresh_token"])).status_code == 400
            assert (await h.mcp(t2["access_token"])).status_code == 401
    run(go())


def test_ac15_rotation(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            t1 = await h.flow(cid, sec)
            r = await h.refresh(cid, sec, t1["refresh_token"])
            assert r.status_code == 200
            t2 = r.json()
            assert t2["refresh_token"] != t1["refresh_token"] and t2["access_token"] != t1["access_token"]
            assert (await h.mcp(t1["access_token"])).status_code == 401
            assert (await h.mcp(t2["access_token"])).status_code == 200
    run(go())


def test_ac16_grace_reissues_and_revokes_first_successor(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            t1 = await h.flow(cid, sec)
            t2 = (await h.refresh(cid, sec, t1["refresh_token"])).json()
            h.clock.advance(10)
            r = await h.refresh(cid, sec, t1["refresh_token"])
            assert r.status_code == 200
            t3 = r.json()
            assert (await h.mcp(t2["access_token"])).status_code == 401
            assert (await h.mcp(t3["access_token"])).status_code == 200
            r = await h.refresh(cid, sec, t2["refresh_token"])
            assert r.status_code == 400
            assert (await h.mcp(t3["access_token"])).status_code == 401  # family revoked
    run(go())


def test_ac16_n_grace_after_successor_used_revokes_family(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            t1 = await h.flow(cid, sec)
            t2 = (await h.refresh(cid, sec, t1["refresh_token"])).json()
            t3 = (await h.refresh(cid, sec, t2["refresh_token"])).json()
            h.clock.advance(5)
            assert (await h.refresh(cid, sec, t1["refresh_token"])).status_code == 400
            assert (await h.mcp(t3["access_token"])).status_code == 401
            assert (await h.refresh(cid, sec, t3["refresh_token"])).status_code == 400
    run(go())


def test_ac16_n_grace_does_not_extend(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            t1 = await h.flow(cid, sec)
            await h.refresh(cid, sec, t1["refresh_token"])
            h.clock.advance(10)
            assert (await h.refresh(cid, sec, t1["refresh_token"])).status_code == 200
            h.clock.advance(25)  # 35 s after the original rotation
            assert (await h.refresh(cid, sec, t1["refresh_token"])).status_code == 400
    run(go())


# ---- AC-17 ------------------------------------------------------------------------------------------
def test_ac17_n_resource_binding(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            s = await h.start(cid, resource="https://evil.example/mcp")
            assert s["resp"].status_code == 302 and q(s["resp"])["error"] == ["invalid_target"] and s["req"] is None
            s = await h.start(cid, resource=None)
            assert q(s["resp"])["error"] == ["invalid_target"]
            t = await h.flow(cid, sec)
            assert (await h.mcp(t["access_token"])).status_code == 200
            rows_n = h.store.run("UPDATE tokens SET resource='https://evil.example/mcp' WHERE kind='access'")
            assert rows_n == 1
            assert (await h.mcp(t["access_token"])).status_code == 401
    run(go())


def test_ac17_missing_resource_bound_when_not_required_but_wrong_still_refused(tmp_path):
    async def go():
        async with H(tmp_path, require_resource=False) as h:
            cid, sec = h.new_client()
            s = await h.start(cid, resource=None)
            assert s["req"]
            s = await h.start(cid, resource="https://evil.example/mcp")
            assert q(s["resp"])["error"] == ["invalid_target"]
            code, _, s = await h.approve(cid, resource=None)
            t = (await h.token(cid, sec, code, s["verifier"], resource=None)).json()
            assert (await h.mcp(t["access_token"])).status_code == 200
    run(go())


# ---- AC-18 ------------------------------------------------------------------------------------------
def test_ac18_n_expired_access_token(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            t = await h.flow(cid, sec)
            h.clock.advance(901)
            r = await h.mcp(t["access_token"])
            assert r.status_code == 401
            assert "resource_metadata=" in r.headers["www-authenticate"]
    run(go())


# ---- AC-19 ------------------------------------------------------------------------------------------
def test_ac19_n_code_and_pending_expiry(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            code, _, s = await h.approve(cid)
            h.clock.advance(61)
            r = await h.token(cid, sec, code, s["verifier"])
            assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
            s = await h.start(cid)
            csrf = h.csrf_of((await h.page(s["req"])).text)
            h.clock.advance(601)
            assert (await h.page(s["req"])).status_code == 400
            assert (await h.post_consent(s["req"], csrf, h.code())).status_code == 400
    run(go())


# ---- AC-20 / AC-21 ------------------------------------------------------------------------------------
def test_ac20_n_totp_lockout_and_hard_lock(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            h.clock.to_day_offset(3600)
            cid, sec = h.new_client()
            s0 = await h.start(cid)  # a pending request with a real csrf, viewed before the lock
            csrf0 = h.csrf_of((await h.page(s0["req"])).text)
            for _ in range(5):
                s = await h.start(cid)
                csrf = h.csrf_of((await h.page(s["req"])).text)
                r = await h.post_consent(s["req"], csrf, h.bad_code())
                assert r.status_code == 200 and "location" not in r.headers
            s = await h.start(cid)
            page = await h.page(s["req"])
            assert "locked" in page.text.lower() and "name=csrf" not in page.text
            r = await h.post_consent(s0["req"], csrf0, h.code())  # real csrf, valid code, but locked
            assert r.status_code == 200 and "locked" in r.text.lower() and "location" not in r.headers
            assert rows(h, "select count(*) from codes")[0][0] == 0  # nothing issued
            h.clock.advance(901)
            s = await h.start(cid)
            csrf = h.csrf_of((await h.page(s["req"])).text)
            r = await h.post_consent(s["req"], csrf, h.code())
            assert r.status_code == 303 and "code=" in r.headers["location"]
            # 5 more failures the same day (day total 10) -> hard lock; time does not clear it
            h.store.run("UPDATE totp_state SET day_fails=9")
            s = await h.start(cid)
            csrf = h.csrf_of((await h.page(s["req"])).text)
            await h.post_consent(s["req"], csrf, h.bad_code())
            h.clock.advance(100000)
            assert h.store.totp_lock() == "hard_locked"
            assert "name=csrf" not in (await h.page(s["req"])).text
            admin.main(["unlock"], cfg=h.cfg, store=h.store, out=lambda *_: None)
            assert h.store.totp_lock() is None
            s = await h.start(cid)
            csrf = h.csrf_of((await h.page(s["req"])).text)
            assert (await h.post_consent(s["req"], csrf, h.code())).status_code == 303
    run(go())


def test_ac20_n_exact_lock_semantics(tmp_path):
    """Direct store check: 5 fails lock for lock_s, a correct code is refused while locked, accepted after."""
    async def go():
        async with H(tmp_path) as h:
            h.clock.to_day_offset(3600)
            ok = lambda now: consent.totp_match(SECRET, consent.hotp(SECRET, int(now) // 30), now)
            bad = lambda now: None
            assert [h.store.totp_attempt(bad, h.cfg) for _ in range(5)] == ["bad"] * 5
            assert h.store.totp_attempt(ok, h.cfg) == "locked"
            h.clock.advance(899)
            assert h.store.totp_attempt(ok, h.cfg) == "locked"
            h.clock.advance(2)
            assert h.store.totp_attempt(ok, h.cfg) == "ok"
            assert [h.store.totp_attempt(bad, h.cfg) for _ in range(4)] == ["bad"] * 4
            assert h.store.totp_lock() is None
            assert h.store.totp_attempt(bad, h.cfg) == "bad"  # 10th failure of the day
            assert h.store.totp_lock() == "hard_locked"
            h.clock.advance(100000)
            assert h.store.totp_attempt(lambda n: int(n) // 30 + 5, h.cfg) == "hard_locked"
    run(go())


def test_ac21_n_totp_replay(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            s = await h.start(cid)
            csrf = h.csrf_of((await h.page(s["req"])).text)
            c = h.code()
            assert (await h.post_consent(s["req"], csrf, c)).status_code == 303
            for variant in (c, consent.hotp(SECRET, int(h.clock()) // 30 - 1)):
                s = await h.start(cid)
                csrf = h.csrf_of((await h.page(s["req"])).text)
                r = await h.post_consent(s["req"], csrf, variant)
                assert r.status_code == 200 and "Invalid code" in r.text
    run(go())


def test_totp_rfc6238_vector_and_input_shape():
    key = b"12345678901234567890"
    assert consent.hotp(key, 59 // 30) == "287082"
    assert consent.totp_match(key, "287082", 59) == 1
    assert consent.totp_match(key, "287082", 59 + 400) is None
    for junk in ("", "28708", "2870822", "28708a", "２８７０８２", " 287082", "287082\n"):
        assert consent.totp_match(key, junk, 59) is None


# ---- AC-22 ------------------------------------------------------------------------------------------
def test_ac22_n_csrf_and_origin(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, _ = h.new_client()
            s = await h.start(cid)
            csrf = h.csrf_of((await h.page(s["req"])).text)
            cases = [
                (csrf, {"Origin": "https://evil.example"}),
                (csrf, {"Sec-Fetch-Site": "cross-site"}),
                (csrf, {}),
                ("wrong" + csrf, {"Origin": BASE}),
                ("", {"Origin": BASE}),
            ]
            for tok, hdr in cases:
                r = await h.post_consent(s["req"], tok, h.code(), headers=hdr)
                assert r.status_code == 403, (tok, hdr)
            assert rows(h, "select count(*) from codes")[0][0] == 0
            r = await h.post_consent(s["req"], csrf, h.code(), headers={"Sec-Fetch-Site": "same-origin"})
            assert r.status_code == 303  # same-origin without Origin is accepted; pending was not burned
    run(go())


def test_ac22_csrf_unusable_before_page_view(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, _ = h.new_client()
            s = await h.start(cid)
            assert (await h.post_consent(s["req"], "", h.code())).status_code == 403
    run(go())


# ---- AC-23 ------------------------------------------------------------------------------------------
def test_ac23_deny(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, _ = h.new_client()
            s = await h.start(cid, state="orig-state")
            csrf = h.csrf_of((await h.page(s["req"])).text)
            r = await h.post_consent(s["req"], csrf, "", action="deny")
            assert r.status_code == 303 and r.headers["location"].startswith(REDIRECT)
            assert q(r)["error"] == ["access_denied"] and q(r)["state"] == ["orig-state"]
            assert (await h.page(s["req"])).status_code == 400
            assert rows(h, "select count(*) from codes")[0][0] == 0
    run(go())


# ---- AC-24 / AC-25 ------------------------------------------------------------------------------------
def test_ac24_n_dcr_policy(tmp_path):
    async def go():
        async with H(tmp_path, max_clients=3) as h:
            assert (await h.register()).status_code == 400  # closed by default
            h.open_dcr()
            r = await h.register()
            assert r.status_code == 201
            d = r.json()
            # bad shapes
            assert (await h.register(grant_types=["authorization_code", "password"])).status_code == 400
            assert (await h.register(response_types=["code", "token"])).status_code == 400
            # closes after the first consent
            code, _, s = await h.approve(d["client_id"])
            assert (await h.token(d["client_id"], d["client_secret"], code, s["verifier"])).status_code == 200
            assert (await h.register()).status_code == 400
            assert h.store.get_setting("dcr_open_until") == "0"
    run(go())


def test_ac24_n_dcr_expiry_and_max_clients(tmp_path):
    async def go():
        async with H(tmp_path, max_clients=2) as h:
            h.new_client()
            h.open_dcr(10)
            assert (await h.register()).status_code == 201
            assert (await h.register()).status_code == 400  # max_clients
            h.clock.advance(601)
            assert (await h.register()).status_code == 400  # window expired
        async with H(tmp_path / "b") as h:
            h.open_dcr(1)
            h.clock.advance(61)
            assert (await h.register()).status_code == 400
    run(go())


def test_ac24_n_dcr_bad_grant_and_response_types_direct(tmp_path):
    """Direct provider calls: the SDK's own validation may stop these over HTTP, so prove the provider policy itself."""
    from mcp.server.auth.provider import RegistrationError
    from mcp.shared.auth import OAuthClientInformationFull
    from wa_remote.store import Provider

    async def go():
        async with H(tmp_path) as h:
            h.open_dcr()
            prov = Provider(h.store, h.cfg)

            def info(**over):
                base = dict(client_id="c1", client_secret="s", redirect_uris=[REDIRECT],
                            token_endpoint_auth_method="client_secret_post")
                return OAuthClientInformationFull(**{**base, **over})
            cases = [({"grant_types": ["authorization_code", "password"]}, "grant_types"),
                     ({"grant_types": ["client_credentials"]}, "grant_types"),
                     ({"response_types": ["code", "token"]}, "response_types"),
                     ({"response_types": ["token"]}, "response_types"),
                     ({"redirect_uris": [REDIRECT + "/x"]}, "redirect_uri"),
                     ({"redirect_uris": ["https://claude.ai"]}, "redirect_uri"),
                     ({"redirect_uris": [REDIRECT, "https://evil.example/cb"]}, "redirect_uri")]
            for over, why in cases:
                with pytest.raises(RegistrationError) as e:
                    await prov.register_client(info(**over))
                assert why in e.value.error_description, (over, e.value.error_description)
            assert h.store.client_count() == 0
            await prov.register_client(info())  # control: a compliant registration passes
            assert h.store.client_count() == 1
    run(go())


def test_ac24_n_dcr_bad_auth_method_direct(tmp_path):
    from mcp.server.auth.provider import RegistrationError
    from mcp.shared.auth import OAuthClientInformationFull

    async def go():
        async with H(tmp_path) as h:
            h.open_dcr()
            info = OAuthClientInformationFull(client_id="c1", client_secret="s", redirect_uris=[REDIRECT],
                                              token_endpoint_auth_method="tls_client_auth")
            with pytest.raises(RegistrationError):
                from wa_remote.store import Provider
                await Provider(h.store, h.cfg).register_client(info)
    run(go())


def test_ac24_dcr_metadata_sanitized(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            h.open_dcr()
            r = await h.register(client_name="x" * 65, logo_uri="https://evil.example/l.png", client_uri="https://evil.example")
            assert r.status_code == 201
            body = r.json()
            assert body["client_name"] == "unnamed client" and "logo_uri" not in body and "client_uri" not in body
            stored = rows(h, "select info_json from clients where client_id=?", (body["client_id"],))[0][0]
            assert "evil.example" not in stored
    run(go())


def test_ac25_n_stale_dcr_client(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            h.open_dcr()
            d = (await h.register()).json()
            h.clock.advance(601)
            s = await h.start(d["client_id"])
            assert s["resp"].status_code == 302 and q(s["resp"])["error"] == ["access_denied"] and s["req"] is None
            h.open_dcr()
            await h.register()  # register prunes the stale one
            assert rows(h, "select count(*) from clients where client_id=?", (d["client_id"],))[0][0] == 0
            s = await h.start(d["client_id"])
            assert s["resp"].status_code == 400
        async with H(tmp_path / "b") as h:  # startup prune
            h.open_dcr()
            d = (await h.register()).json()
            h.clock.advance(601)
            h.store.prune(h.cfg.pending_ttl_s)
            assert rows(h, "select count(*) from clients")[0][0] == 0
    run(go())


# ---- AC-26 ------------------------------------------------------------------------------------------
def test_ac26_consent_page_content_and_headers(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            h.open_dcr()
            name = "<script>alert(1)</script>"
            d = (await h.register(client_name=name)).json()
            h.clock.advance(120)
            s = await h.start(d["client_id"])
            h.clock.advance(40)
            r = await h.page(s["req"])
            t = r.text
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in t and "<script" not in t
            assert "dynamic registration" in t and "registered 2 minutes ago" in t and "request started 40 s ago" in t
            assert "last 2 minutes" in t and "claude.ai" in t and "read-only" in t
            assert "whatsapp.archive.read" in t and "private direct messages" in t and "media" in t
            csp = r.headers["content-security-policy"]
            assert "frame-ancestors 'none'" in csp and "form-action 'self' https://claude.ai" in csp
            assert "default-src 'none'" in csp and "base-uri 'none'" in csp
            assert r.headers["x-frame-options"] == "DENY" and r.headers["referrer-policy"] == "same-origin"
            assert "no-store" in r.headers["cache-control"]
            cid, _ = h.new_client()
            s = await h.start(cid)
            assert "static (pre-registered)" in (await h.page(s["req"])).text
    run(go())


# ---- AC-27 ------------------------------------------------------------------------------------------
def test_ac27_no_raw_secrets_in_db(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            s = await h.start(cid)
            csrf = h.csrf_of((await h.page(s["req"])).text)
            r = await h.post_consent(s["req"], csrf, h.code())
            code = q(r)["code"][0]
            t = (await h.token(cid, sec, code, s["verifier"])).json()
            t2 = (await h.refresh(cid, sec, t["refresh_token"])).json()
            raw = h.store.path.read_bytes()
            for secret in (code, s["req"], csrf, t["access_token"], t["refresh_token"], t2["access_token"],
                           t2["refresh_token"], s["verifier"]):
                assert secret.encode() not in raw, secret[:6]
    run(go())


def test_state_dir_and_file_permissions(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            assert stat.S_IMODE(h.store.path.stat().st_mode) == 0o600
            assert stat.S_IMODE(h.store.path.parent.stat().st_mode) == 0o700
    run(go())


# ---- AC-28 ------------------------------------------------------------------------------------------
@pytest.mark.parametrize("which", ["refresh_token", "access_token"])
def test_ac28_revoke_revokes_family(tmp_path, which):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            t = await h.flow(cid, sec)
            hdr, form = h.creds(cid, sec)
            r = await h.http.post("/revoke", data={**form, "token": t[which]}, headers=hdr)
            assert r.status_code == 200
            assert (await h.mcp(t["access_token"])).status_code == 401
            assert (await h.refresh(cid, sec, t["refresh_token"])).status_code == 400
    run(go())


def test_ac28_n_other_client_cannot_revoke(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            a, asec = h.new_client()
            b, bsec = h.new_client()
            t = await h.flow(a, asec)
            hdr, form = h.creds(b, bsec)
            await h.http.post("/revoke", data={**form, "token": t["refresh_token"]}, headers=hdr)
            assert (await h.mcp(t["access_token"])).status_code == 200
    run(go())


# ---- AC-29 ------------------------------------------------------------------------------------------
def test_ac29_admin_revoke_all_and_unlock(tmp_path, capsys):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            t = await h.flow(cid, sec)
            await h.flow(cid, sec)
            h.open_dcr()
            assert h.store.active_token_count() == 4
            assert admin.main(["revoke-all"], cfg=h.cfg, store=h.store) == 0
            assert h.store.active_token_count() == 0 and not h.store.dcr_open()
            assert (await h.mcp(t["access_token"])).status_code == 401
            assert rows(h, "select count(*) from clients")[0][0] == 1
            admin.main(["revoke-all", "--purge-clients"], cfg=h.cfg, store=h.store, out=lambda *_: None)
            assert rows(h, "select count(*) from clients")[0][0] == 0
            h.store.run("UPDATE totp_state SET hard_locked=1, day_fails=10")
            assert h.store.totp_lock() == "hard_locked"
            admin.main(["unlock"], cfg=h.cfg, store=h.store, out=lambda *_: None)
            assert h.store.totp_lock() is None
    run(go())


def test_admin_add_client_cli_and_open_dcr_bounds(tmp_path):
    cfgd = {"state_dir": str(tmp_path / "s")}
    from wa_remote import config as config_mod
    cfg = config_mod.from_dict(cfgd)
    st = Store(cfg.state_path / "auth.db")
    lines = []
    assert admin.main(["add-client", "--name", "n", "--auth-method", "client_secret_basic"], cfg=cfg, store=st,
                      out=lines.append) == 0
    assert re.search(r"client_id: [0-9a-f-]{36}", lines[0]) and re.search(r"client_secret: [0-9a-f]{64}", lines[0])
    with pytest.raises(SystemExit):
        admin.main(["open-dcr", "--minutes", "31"], cfg=cfg, store=st)
    with pytest.raises(SystemExit):
        admin.main(["open-dcr", "--minutes", "0"], cfg=cfg, store=st)
    assert not st.dcr_open()


def test_admin_init_totp_keeps_secret_out_of_argv(tmp_path, monkeypatch):
    from wa_remote import config as config_mod
    monkeypatch.setattr(admin, "keychain_exists", lambda *a, **k: False)
    cfg = config_mod.from_dict({"state_dir": str(tmp_path / "s")})
    calls, lines = [], []

    def runner(argv, **kw):
        calls.append((argv, kw))

        class R:
            returncode = 0
        return R()

    import time as _t
    orig = admin.keychain_store
    admin.keychain_store = lambda svc, b32: orig(svc, b32, runner=runner)
    try:
        def ask(_):
            import base64
            b32 = re.search(r"-w (\S+)", calls[0][1]["input"]).group(1)
            return consent.hotp(base64.b32decode(b32), int(_t.time()) // 30)
        assert admin.main(["init-totp"], cfg=cfg, ask=ask, out=lines.append) == 0
    finally:
        admin.keychain_store = orig
    argv, kw = calls[0]
    b32 = re.search(r"-w (\S+)", kw["input"]).group(1)
    assert argv == ["/usr/bin/security", "-i"] and all(b32 not in a for a in argv)
    assert "whatsapp-mcp-remote-totp" in kw["input"] and f"secret={b32}" in lines[0]


def test_load_totp_secret_uses_security_cli_and_rejects_bad_service(monkeypatch):
    import base64
    import subprocess
    seen = {}

    def fake(argv, **kw):
        seen["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, stdout=base64.b32encode(b"k" * 20).decode() + "\n", stderr="")
    monkeypatch.setattr(consent.subprocess, "run", fake)
    assert consent.load_totp_secret("svc-x") == b"k" * 20
    assert seen["argv"][:2] == ["/usr/bin/security", "find-generic-password"]
    with pytest.raises(RuntimeError):
        consent.load_totp_secret("bad service; rm")
    monkeypatch.setattr(consent.subprocess, "run", lambda a, **k: subprocess.CompletedProcess(a, 44, "", ""))
    with pytest.raises(RuntimeError):
        consent.load_totp_secret("svc-x")


def test_metadata_and_prm_wiring(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            m = (await h.http.get("/.well-known/oauth-authorization-server")).json()
            assert m["issuer"].rstrip("/") == BASE and m["code_challenge_methods_supported"] == ["S256"]
            assert m["revocation_endpoint"].endswith("/revoke") and m["registration_endpoint"].endswith("/register")
            prm = (await h.http.get("/.well-known/oauth-protected-resource/mcp")).json()
            assert prm["resource"] == RESOURCE
            r = await h.mcp(None)
            assert r.status_code == 401 and "resource_metadata" in r.headers["www-authenticate"]
    run(go())


# ---- CP2 review notes ----------------------------------------------------------------------------------
def test_ac14_n_client_cannot_refresh_another_clients_token(tmp_path):  # AC-14 (N)
    async def go():
        async with H(tmp_path) as h:
            c1, s1 = h.new_client()
            c2, s2 = h.new_client()
            t = await h.flow(c1, s1)
            r = await h.refresh(c2, s2, t["refresh_token"])
            assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
            assert rows(h, "select count(*) from families where revoked_at is not null")[0][0] == 0  # not a reuse event
            r = await h.refresh(c1, s1, t["refresh_token"])  # the owner is unaffected
            assert r.status_code == 200 and (await h.mcp(r.json()["access_token"])).status_code == 200
    run(go())


def test_ac13_concurrent_code_claim_has_one_winner(tmp_path):  # AC-13: atomic claim under real thread contention
    import asyncio
    import threading
    from wa_remote.store import Provider

    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            code, _, _ = await h.approve(cid)
            prov = Provider(h.store, h.cfg)
            client = await prov.get_client(cid)
            n, gate, out = 12, threading.Barrier(12), []

            def worker():
                gate.wait()
                try:
                    out.append(asyncio.run(prov.load_authorization_code(client, code)))
                except Exception as e:  # pragma: no cover - would fail the assertions below
                    out.append(e)
            ts = [threading.Thread(target=worker) for _ in range(n)]
            [t.start() for t in ts]
            [t.join(10) for t in ts]
            winners = [o for o in out if o is not None and not isinstance(o, Exception)]
            assert len(out) == n and not [o for o in out if isinstance(o, Exception)]
            assert len(winners) == 1  # exactly one claim; the 11 replays all got None
            assert rows(h, "select count(*) from codes where used_at is not null")[0][0] == 1
            assert rows(h, "select count(*) from tokens")[0][0] == 0
            # replays revoked the family, so even the winner cannot turn the code into tokens now
            from mcp.server.auth.provider import TokenError
            with pytest.raises(TokenError):
                await prov.exchange_authorization_code(client, winners[0])
            assert rows(h, "select count(*) from tokens")[0][0] == 0
    run(go())


def test_authorize_prunes_expired_and_caps_pending(tmp_path):  # CP2 note: pending table is bounded
    from wa_remote.store import MAX_PENDING

    async def go():
        async with H(tmp_path) as h:
            cid, _ = h.new_client()
            starts = [await h.start(cid) for _ in range(MAX_PENDING + 5)]
            assert rows(h, "select count(*) from pending")[0][0] == MAX_PENDING
            assert (await h.page(starts[0]["req"])).status_code == 400   # oldest dropped
            assert (await h.page(starts[-1]["req"])).status_code == 200  # newest usable
            h.clock.advance(601)
            await h.start(cid)
            assert rows(h, "select count(*) from pending")[0][0] == 1    # expired rows pruned on authorize
    run(go())


def test_admin_main_attaches_audit_handler(tmp_path):  # CP2 note: admin events reach audit.log with ts
    from wa_remote import config as config_mod
    cfg = config_mod.from_dict({"state_dir": str(tmp_path / "s")})
    store = Store(cfg.state_path / "auth.db")
    assert admin.main(["open-dcr", "--minutes", "5"], cfg=cfg, store=store, out=lambda *_: None) == 0
    assert admin.main(["revoke-all"], cfg=cfg, store=store, out=lambda *_: None) == 0
    recs = [json.loads(x) for x in (cfg.state_path / "audit.log").read_text().splitlines()]
    ev = {r["event"]: r for r in recs}
    assert ev["dcr_opened"]["minutes"] == 5 and "ts" in ev["dcr_opened"]
    assert ev["family_revoked"]["reason"] == "revoke_all"
    assert stat.S_IMODE((cfg.state_path / "audit.log").stat().st_mode) == 0o600


def test_admin_init_totp_confirms_before_overwriting(tmp_path, monkeypatch):  # CP2 note
    from wa_remote import config as config_mod
    cfg = config_mod.from_dict({"state_dir": str(tmp_path / "s")})
    monkeypatch.setattr(admin, "keychain_exists", lambda *a, **k: True)
    stored, lines = [], []
    monkeypatch.setattr(admin, "keychain_store", lambda svc, b32: stored.append(b32))
    # wrong answer: aborted, nothing stored
    assert admin.main(["init-totp"], cfg=cfg, ask=lambda _: "no", out=lines.append) == 1
    assert not stored and "REPLACES" in lines[0] and "Aborted" in lines[-1]
    # --yes skips the question (ask would fail the test if called for the confirmation)
    import base64
    import time as _t

    def ask(prompt):
        assert "6-digit" in prompt
        return consent.hotp(base64.b32decode(stored[-1]), int(_t.time()) // 30)
    lines.clear()
    assert admin.main(["init-totp", "--yes"], cfg=cfg, ask=ask, out=lines.append) == 0
    assert len(stored) == 1 and "Restart the server" in lines[-1]
    # typing the confirmation word also proceeds
    answers = iter(["overwrite"])

    def ask2(prompt):
        a = next(answers, None)
        return a if a else consent.hotp(base64.b32decode(stored[-1]), int(_t.time()) // 30)
    assert admin.main(["init-totp"], cfg=cfg, ask=ask2, out=lambda *_: None) == 0 and len(stored) == 2

"""CP3: guard middleware, audit log, startup checks, kill switch, plist. Test ids are AC ids."""
import asyncio
import dataclasses
import json
import os
import plistlib
import shutil
import sqlite3
import stat
import subprocess
from pathlib import Path

import pytest

from wa_remote import config as config_mod
from wa_remote import guard
from wa_remote.config import Config

ROOT = Path(__file__).resolve().parent.parent
HOST = "wa.tail1234.ts.net"
OK_IP = "160.79.104.10"
BAD_IP = "8.8.8.8"
FIXTURE_SECRETS = ["HIDDENSECRET", "NEEDLEQUERY", "15550001111", "111111111-1@g.us", "wat_SECRETTOKEN", "Family Group"]
IP_PATHS = [("POST", "/mcp"), ("POST", "/token"), ("POST", "/register"), ("POST", "/revoke"),
            ("GET", "/.well-known/oauth-authorization-server"), ("GET", "/.well-known/oauth-protected-resource/mcp")]
ALL_PATHS = IP_PATHS + [("GET", "/authorize"), ("POST", "/authorize"), ("GET", "/consent"), ("POST", "/consent")]


def mkcfg(tmp_path, **kw):
    kw.setdefault("public_host", HOST)
    kw.setdefault("state_dir", str(tmp_path / "state"))
    kw.setdefault("openai_ip_file", None)
    return config_mod.from_dict(kw)


class Dummy:
    """Tiny ASGI app: reads the body, records it, answers 200 JSON (or a given body)."""

    def __init__(self, resp=b'{"ok":true}', headers=()):
        self.calls, self.resp, self.headers, self.lifespan = [], resp, list(headers), 0

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            self.lifespan += 1
            return
        body = b""
        while True:
            m = await receive()
            body += m.get("body", b"")
            if not m.get("more_body"):
                break
        self.calls.append((scope["method"], scope["path"], body))
        await send({"type": "http.response.start", "status": 200, "headers": [
            (b"content-type", b"application/json"), (b"cache-control", b"max-age=60"),
            (b"x-content-type-options", b"sniff"), *self.headers]})
        await send({"type": "http.response.body", "body": self.resp})


async def call(app, method="GET", path="/mcp", headers=(), body=b"", chunks=None, ip=OK_IP, host=HOST,
               peer=("127.0.0.1", 5000), query=b"", xff=True):
    hdrs = [(k.lower().encode(), v.encode()) for k, v in headers]
    if host is not None:
        hdrs.append((b"host", host.encode()))
    if ip is not None and xff:
        hdrs.append((b"x-forwarded-for", ip.encode()))
    scope = {"type": "http", "method": method, "path": path, "query_string": query, "headers": hdrs,
             "client": peer, "scheme": "https", "http_version": "1.1"}
    parts = chunks if chunks is not None else [body]
    q = [{"type": "http.request", "body": b, "more_body": i < len(parts) - 1} for i, b in enumerate(parts)]
    out = {"status": None, "headers": {}, "body": b""}

    async def receive():
        if q:
            return q.pop(0)
        await asyncio.sleep(3600)

    async def send(m):
        if m["type"] == "http.response.start":
            out["status"] = m["status"]
            out["headers"] = {k.decode(): v.decode() for k, v in m["headers"]}
        elif m["type"] == "http.response.body":
            out["body"] += m.get("body", b"")

    await asyncio.wait_for(app(scope, receive, send), 5)
    return out


def run(c):
    return asyncio.run(c)


@pytest.fixture
def cfg(tmp_path):
    return mkcfg(tmp_path)


@pytest.fixture
def audit_file(cfg):
    guard.setup_logging(cfg)
    yield cfg.state_path / "audit.log"
    for h in list(guard._audit_log.handlers):
        guard._audit_log.removeHandler(h)
        h.close()
    guard._audit_log.addHandler(__import__("logging").NullHandler())


def lines(p):
    return [json.loads(x) for x in p.read_text().splitlines()]


# ---- IP allowlist ------------------------------------------------------------------------

@pytest.mark.parametrize("method,path", IP_PATHS)
def test_ac30_non_allowlisted_ip_denied(cfg, method, path):  # AC-30 (N)
    d = Dummy()
    r = run(call(guard.wrap(d, cfg), method, path, ip=BAD_IP))
    assert r["status"] == 403 and not d.calls


@pytest.mark.parametrize("ip", [OK_IP, "153.61.208.5"])
@pytest.mark.parametrize("method,path", IP_PATHS)
def test_ac31_allowlisted_ips_pass(cfg, method, path, ip):  # AC-31
    d = Dummy()
    assert run(call(guard.wrap(d, cfg), method, path, ip=ip))["status"] == 200 and d.calls


def test_ac31_boundaries(cfg):  # AC-31 (range edges)
    g = guard.wrap(Dummy(), cfg)
    for ip, want in [("160.79.103.255", 403), ("160.79.104.0", 200), ("160.79.111.255", 200), ("160.79.112.0", 403),
                     ("153.61.207.255", 403), ("153.61.208.0", 200), ("153.61.223.255", 200), ("153.61.224.0", 403)]:
        assert run(call(g, ip=ip))["status"] == want, ip


@pytest.mark.parametrize("xff", [
    "160.79.104.10, 8.8.8.8", "8.8.8.8, 160.79.104.10", "", " ", "garbage", "2001:db8::1", "160.79.104.010",
    "160.79.104", "160.79.104.10:80", "0x9f.79.104.10", "160.79.104.10,", "999.1.1.1",
    "::ffff:160.79.104.10", "::FFFF:a04f:680a", "[::ffff:160.79.104.10]"])
def test_ac32_spoof_shapes_denied(cfg, xff):  # AC-32 (N)
    d = Dummy()
    r = run(call(guard.wrap(d, cfg), headers=[("x-forwarded-for", xff)], xff=False))
    assert r["status"] == 403 and not d.calls


def test_ac32_missing_duplicate_and_extra_headers(cfg):  # AC-32 (N)
    g = guard.wrap(Dummy(), cfg)
    assert run(call(g, xff=False))["status"] == 403  # no header at all
    dup = [("x-forwarded-for", OK_IP), ("x-forwarded-for", OK_IP)]
    assert run(call(g, headers=dup, xff=False))["status"] == 403
    assert run(call(g, headers=[("x-real-ip", OK_IP)]))["status"] == 403
    assert run(call(g, headers=[("forwarded", "for=" + OK_IP)]))["status"] == 403
    assert run(call(g))["status"] == 200  # control


def test_ac32_non_loopback_peer_ignores_header(cfg):  # AC-32 (N)
    d = Dummy()
    for peer in [("10.1.2.3", 1), ("160.79.104.10", 1), None]:
        assert run(call(guard.wrap(d, cfg), peer=peer))["status"] == 403
    assert not d.calls
    assert run(call(guard.wrap(d, cfg), peer=("::1", 1)))["status"] == 200


def test_ac32_ip_mode_off_allows_unresolved(tmp_path):
    d = Dummy()
    g = guard.wrap(d, mkcfg(tmp_path, ip_mode="off"))
    assert run(call(g, ip=BAD_IP))["status"] == 200


@pytest.mark.parametrize("method,path", [("GET", "/authorize"), ("POST", "/authorize"), ("GET", "/consent"),
                                         ("POST", "/consent")])
def test_ac33_authorize_consent_not_ip_gated(cfg, method, path):  # AC-33
    assert run(call(guard.wrap(Dummy(), cfg), method, path, ip=BAD_IP))["status"] == 200
    assert run(call(guard.wrap(Dummy(), cfg), method, path, xff=False))["status"] == 200


# ---- Host / Origin / paths ---------------------------------------------------------------

@pytest.mark.parametrize("method,path", ALL_PATHS)
def test_ac34_bad_host_421(cfg, method, path):  # AC-34 (N)
    d = Dummy()
    g = guard.wrap(d, cfg)
    for host in ["evil.example", "127.0.0.1:8765", HOST + ".evil.example", None]:
        assert run(call(g, method, path, host=host))["status"] == 421
    assert not d.calls
    assert run(call(g, method, path, host=HOST + ":443"))["status"] == 200


def test_ac34_duplicate_host_421(cfg):  # AC-34 (N)
    assert run(call(guard.wrap(Dummy(), cfg), headers=[("host", "evil.example")]))["status"] == 421


def test_ac34_mcp_transport_security_also_rejects_bad_host(tmp_path):  # AC-34: SDK layer (defence in depth)
    from mcp.server.mcpserver import MCPServer
    from mcp.server.transport_security import TransportSecuritySettings
    cfg = mkcfg(tmp_path)
    app = MCPServer("t").streamable_http_app(
        json_response=True, stateless_http=True, host="127.0.0.1",
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=list(cfg.allowed_hosts),
            allowed_origins=list(cfg.allowed_origins)))
    hdr = [("content-type", "application/json"), ("accept", "application/json, text/event-stream")]
    body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'

    async def go():
        async with app.router.lifespan_context(app):
            return await call(app, "POST", "/mcp", headers=hdr, body=body, host="evil.example")
    assert run(go())["status"] in (400, 421)


@pytest.mark.parametrize("path", ["/mcp", "/token", "/consent"])
def test_ac35_bad_origin_403(cfg, path):  # AC-35 (N)
    d = Dummy()
    g = guard.wrap(d, cfg)
    for origin in ["https://evil.example", "null", "http://" + HOST, "https://claude.ai.evil.example"]:
        assert run(call(g, "POST", path, headers=[("origin", origin)]))["status"] == 403
    assert not d.calls
    for ok in ["https://claude.ai", "https://chatgpt.com", "https://" + HOST]:
        assert run(call(g, "POST", path, headers=[("origin", ok)]))["status"] == 200


def test_ac36_unknown_paths_and_methods_404(cfg):  # AC-36 (N)
    d = Dummy()
    g = guard.wrap(d, cfg)
    cases = [("GET", "/"), ("GET", "/admin"), ("GET", "/mcp/"), ("GET", "/mcp/../token"), ("OPTIONS", "/mcp"),
             ("OPTIONS", "/token"), ("HEAD", "/mcp"), ("PUT", "/mcp"), ("GET", "/token"), ("DELETE", "/token"),
             ("POST", "/.well-known/oauth-authorization-server"), ("GET", "/.well-known/other"),
             ("GET", "/register"), ("PATCH", "/consent"), ("GET", "/revoke"), ("GET", "//mcp"), ("GET", "/MCP"), ("POST", "/MCP"),
             ("GET", "/mcp%2f"), ("POST", "/mcp%2F"), ("GET", "/mcp?x"), ("POST", "/mcp;x"), ("GET", "/Token"),
             ("POST", "/TOKEN"), ("GET", "/.well-known/OAuth-authorization-server")]
    for m, p in cases:
        assert run(call(g, m, p))["status"] in (404, 405), (m, p)
    assert not d.calls
    # control: a real query string is not part of the path
    assert run(call(g, "POST", "/mcp", query=b"x"))["status"] == 200


def test_ac36_method_checked_before_ip(cfg):
    assert run(call(guard.wrap(Dummy(), cfg), "OPTIONS", "/mcp", ip=BAD_IP))["status"] == 404


# ---- rate limits -------------------------------------------------------------------------

def test_ac37_per_ip_limit_and_consent_bucket_separate(tmp_path):  # AC-37 (N)
    cfg = mkcfg(tmp_path, rate_per_ip_per_min=3, consent_post_per_ip_per_min=2)
    t = [0.0]
    g = guard.wrap(Dummy(), cfg, clock=lambda: t[0])
    for _ in range(2):
        assert run(call(g, "POST", "/consent"))["status"] == 200
    r = run(call(g, "POST", "/consent"))
    assert r["status"] == 429 and int(r["headers"]["retry-after"]) >= 1
    for _ in range(3):  # POST /consent did not drain the per-IP bucket
        assert run(call(g, "GET", "/mcp"))["status"] == 200
    r = run(call(g, "GET", "/mcp"))
    assert r["status"] == 429 and int(r["headers"]["retry-after"]) >= 1
    assert run(call(g, "GET", "/mcp", ip="153.61.208.5"))["status"] == 200  # other IP unaffected
    assert run(call(g, "POST", "/consent", ip="153.61.208.5"))["status"] == 200
    t[0] += 60  # refill
    assert run(call(g, "GET", "/mcp"))["status"] == 200


def test_ac37_bucket_eviction_never_clears_and_keeps_hot_keys(tmp_path):  # AC-37 (N): table cap
    t = [0.0]
    b = guard._Buckets(1, 60, lambda: t[0], max_keys=5)
    assert b.take("victim") == 0 and b.take("victim") >= 1  # drained
    for i in range(50):                                      # flood of distinct keys
        b.take(f"flood{i}")
        assert len(b.b) <= 5
        assert b.take("victim") >= 1                         # touched each round: newest, so never evicted
    t[0] += 1000                                             # everything idle and refilled
    for i in range(10):
        b.take(f"late{i}")
    assert len(b.b) <= 5


def test_ac37_bucket_cap_evicts_oldest_not_everything(tmp_path):  # AC-37 (N)
    t = [0.0]
    b = guard._Buckets(1, 60, lambda: t[0], max_keys=3)
    for k in ("a", "b", "c"):
        b.take(k)
        t[0] += 1
    b.take("d")                       # table full, nothing refilled: only the oldest ("a") goes
    assert set(b.b) == {"b", "c", "d"}
    assert b.take("c") >= 1           # surviving entries keep their drained state
    t[0] += 100                       # "b" and "c" and "d" refill: idle entries are dropped first, then room is made
    b.take("e")
    assert "e" in b.b and len(b.b) <= 3


def test_ac37_consent_bucket_survives_key_flood(tmp_path):  # AC-37 (N): guard-level, consent bucket never cleared
    cfg = mkcfg(tmp_path, consent_post_per_ip_per_min=1, ip_mode="off")
    g = guard.wrap(Dummy(), cfg, clock=lambda: 0.0)
    g.consent_bucket.max_keys = 4
    assert run(call(g, "POST", "/consent", ip="153.61.208.5"))["status"] == 200
    assert run(call(g, "POST", "/consent", ip="153.61.208.5"))["status"] == 429
    for i in range(1, 30):
        run(call(g, "POST", "/consent", ip=f"153.61.208.{i + 10}"))
        assert run(call(g, "POST", "/consent", ip="153.61.208.5"))["status"] == 429  # still limited, never reset
    assert len(g.consent_bucket.b) <= 4


def test_ac37_register_global_limit(tmp_path):  # AC-37 (N)
    cfg = mkcfg(tmp_path, register_per_hour=2)
    g = guard.wrap(Dummy(), cfg, clock=lambda: 0.0)
    assert run(call(g, "POST", "/register"))["status"] == 200
    assert run(call(g, "POST", "/register", ip="153.61.208.5"))["status"] == 200
    r = run(call(g, "POST", "/register", ip="160.79.105.1"))
    assert r["status"] == 429 and int(r["headers"]["retry-after"]) >= 1


def test_ac37_unknown_ip_shares_one_bucket(tmp_path):
    cfg = mkcfg(tmp_path, ip_mode="off", rate_per_ip_per_min=2)
    g = guard.wrap(Dummy(), cfg, clock=lambda: 0.0)
    codes = [run(call(g, "GET", "/authorize", xff=False))["status"] for _ in range(3)]
    assert codes == [200, 200, 429]


# ---- body caps ---------------------------------------------------------------------------

def test_ac38_declared_and_streamed_413(cfg):  # AC-38 (N)
    d = Dummy()
    g = guard.wrap(d, cfg)
    big = b"x" * (cfg.body_max_oauth + 1)
    assert run(call(g, "POST", "/token", body=big, headers=[("content-length", str(len(big)))]))["status"] == 413
    assert run(call(g, "POST", "/token", chunks=[big[:9000], big[9000:]]))["status"] == 413  # no content-length
    # a lying (small) declared length does not help; streamed bytes are counted
    assert run(call(g, "POST", "/token", chunks=[big[:9000], big[9000:]],
                    headers=[("content-length", "10")]))["status"] == 413
    assert run(call(g, "POST", "/mcp", body=b"x" * (cfg.body_max_mcp + 1)))["status"] == 413
    assert not d.calls
    assert run(call(g, "POST", "/mcp", body=b"x" * cfg.body_max_mcp))["status"] == 200  # mcp cap is bigger
    assert run(call(g, "POST", "/token", body=b"x" * cfg.body_max_oauth))["status"] == 200
    assert d.calls[-1][2] == b"x" * cfg.body_max_oauth  # body replayed intact


@pytest.mark.parametrize("cl", ["abc", "-1", "1e3", "5, 5", "1" * 13, "0" * 13, "9" * 400, "²"])
def test_ac38_bad_content_length_400(cfg, cl):  # AC-38 (N): non-digits, duplicates and more than 12 digits
    d = Dummy()
    assert run(call(guard.wrap(d, cfg), "POST", "/token", headers=[("content-length", cl)]))["status"] == 400
    assert not d.calls


def test_ac38_twelve_digit_length_is_413_not_400(cfg):  # AC-38
    r = run(call(guard.wrap(Dummy(), cfg), "POST", "/token", headers=[("content-length", "9" * 12)]))
    assert r["status"] == 413


# ---- kill file / lifespan / headers / errors ---------------------------------------------

def test_ac39_disabled_503_everywhere(cfg):  # AC-39
    cfg.state_path.mkdir(parents=True)
    d = Dummy()
    g = guard.wrap(d, cfg)
    assert run(call(g, "GET", "/mcp"))["status"] == 200
    (cfg.state_path / "DISABLED").touch()
    for m, p in ALL_PATHS + [("GET", "/nope"), ("OPTIONS", "/mcp")]:
        assert run(call(g, m, p, ip=BAD_IP, host="evil.example"))["status"] == 503
    assert len(d.calls) == 1
    (cfg.state_path / "DISABLED").unlink()
    assert run(call(g, "GET", "/mcp"))["status"] == 200  # checked per request


def test_ac39_kill_file_stat_error_fails_closed(cfg, monkeypatch):  # AC-39 (N)
    cfg.state_path.mkdir(parents=True)
    d = Dummy()
    g = guard.wrap(d, cfg)
    real = os.stat
    err = [PermissionError(13, "denied")]

    def fake(p, *a, **k):
        if str(p) == str(cfg.state_path / "DISABLED"):
            raise err[0]
        return real(p, *a, **k)
    monkeypatch.setattr(guard.os, "stat", fake)
    for e in (PermissionError(13, "denied"), NotADirectoryError(20, "x"), OSError(5, "io")):
        err[0] = e
        assert run(call(g, "GET", "/mcp"))["status"] == 503, type(e)
    err[0] = FileNotFoundError(2, "absent")
    assert run(call(g, "GET", "/mcp"))["status"] == 200  # only "definitely absent" lets requests through
    assert len(d.calls) == 1


def test_ac39_startup_with_disabled_exits_zero(cfg):  # AC-39
    cfg.state_path.mkdir(parents=True)
    (cfg.state_path / "DISABLED").touch()
    with pytest.raises(SystemExit) as e:
        guard.startup_checks(cfg, totp_reader=lambda s: 1 / 0, scope_check=lambda: 1 / 0)
    assert e.value.code == 0


def test_lifespan_passes_through_and_ws_rejected(cfg):
    d = Dummy()
    g = guard.wrap(d, cfg)
    run(g({"type": "lifespan"}, None, None))
    assert d.lifespan == 1
    sent = []

    async def recv():
        return {"type": "websocket.connect"}

    async def snd(m):
        sent.append(m)
    run(g({"type": "websocket", "path": "/mcp", "headers": []}, recv, snd))
    assert sent == [{"type": "websocket.close", "code": 1008}] and not d.calls


def test_ac44_security_headers_on_every_response(tmp_path):  # AC-44
    cfg = mkcfg(tmp_path)
    d = Dummy()
    g = guard.wrap(d, cfg)
    rs = [run(call(g, m, p)) for m, p in ALL_PATHS]                 # 200s from the app
    rs += [run(call(g, "GET", "/nope")), run(call(g, "GET", "/mcp", host="evil.example")),
           run(call(g, "GET", "/mcp", ip=BAD_IP)), run(call(g, "POST", "/token", body=b"x" * 20000))]
    cfg.state_path.mkdir(parents=True, exist_ok=True)
    (cfg.state_path / "DISABLED").touch()
    rs.append(run(call(g, "GET", "/mcp")))
    assert {r["status"] for r in rs} >= {200, 404, 421, 403, 413, 503}
    for r in rs:
        h = r["headers"]
        assert h["x-content-type-options"] == "nosniff" and h["referrer-policy"] == "same-origin"
        assert h["strict-transport-security"].startswith("max-age=")
    assert run(call(guard.wrap(d, mkcfg(tmp_path, state_dir=str(tmp_path / "s2"))), "POST", "/token"))["headers"][
        "cache-control"] == "no-store"
    for p in guard.NO_STORE:
        assert run(call(guard.wrap(d, mkcfg(tmp_path, state_dir=str(tmp_path / "s3"))), "POST", p))[
            "headers"]["cache-control"] == "no-store"


def test_unhandled_exception_is_generic_500(cfg, audit_file, caplog):
    async def boom(scope, receive, send):
        raise RuntimeError("SECRET-DETAIL-HIDDENSECRET")
    r = run(call(guard.wrap(boom, cfg), "GET", "/mcp"))
    assert r["status"] == 500 and r["body"] == b"internal error"
    assert "HIDDENSECRET" not in caplog.text and "HIDDENSECRET" not in audit_file.read_text()


# ---- startup checks ----------------------------------------------------------------------

GOOD_TOTP = lambda svc: "JBSWY3DPEHPK3PXP"  # noqa: E731


def ok_kw():
    return dict(totp_reader=GOOD_TOTP, scope_check=lambda: None)


def test_ac40_startup_ok_and_fixes_loose_permissions(cfg, audit_file):  # AC-40
    d = cfg.state_path
    d.chmod(0o755)
    (d / "auth.db").write_text("")
    (d / "auth.db").chmod(0o644)
    guard.startup_checks(cfg, **ok_kw())
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE((d / "auth.db").stat().st_mode) == 0o600


def test_ac40_refuses_bad_bind(cfg):  # AC-40 (N)
    for host in ["0.0.0.0", "", "::", "localhost", "192.168.1.5"]:
        with pytest.raises(SystemExit) as e:
            guard.startup_checks(cfg, host=host, **ok_kw())
        assert e.value.code != 0 and "bind" in str(e.value.code)


def test_ac40_refuses_http_issuer_and_no_public_host(tmp_path):  # AC-40 (N)
    class HttpCfg(Config):
        issuer_url = property(lambda self: "http://wa.example.ts.net")
    c = HttpCfg(**{**dataclasses.asdict(mkcfg(tmp_path))})
    with pytest.raises(SystemExit, match="issuer"):
        guard.startup_checks(c, **ok_kw())
    with pytest.raises(SystemExit, match="issuer"):
        guard.startup_checks(config_mod.from_dict({"state_dir": str(tmp_path / "x"), "openai_ip_file": None}), **ok_kw())


@pytest.mark.parametrize("bad", ["boom", "", "   ", "not base32 !!", "AB"])
def test_ac40_refuses_missing_or_bad_totp(cfg, bad):  # AC-40 (N)
    def reader(svc):
        if bad == "boom":
            raise RuntimeError("keychain")
        return bad
    with pytest.raises(SystemExit, match="TOTP"):
        guard.startup_checks(cfg, totp_reader=reader, scope_check=lambda: None)


def test_ac40_refuses_missing_scope_views(cfg):  # AC-40 (N)
    def broken():
        raise RuntimeError("scope views missing")
    with pytest.raises(SystemExit, match="scope"):
        guard.startup_checks(cfg, totp_reader=GOOD_TOTP, scope_check=broken)


def test_ac40_real_scope_selfcheck_passes_on_fake_db(cfg, fake):  # AC-40: the default check wired to tools
    guard.startup_checks(cfg, totp_reader=GOOD_TOTP)


def test_ac40_refuses_when_permissions_cannot_be_fixed(cfg, monkeypatch):  # AC-40 (N)
    cfg.state_path.mkdir(parents=True)
    cfg.state_path.chmod(0o755)
    monkeypatch.setattr(guard.os, "chmod", lambda *a, **k: None)  # chmod silently ineffective
    with pytest.raises(SystemExit, match="state dir"):
        guard.startup_checks(cfg, **ok_kw())


def test_ac40_refuses_symlinked_state_dir_and_entries(tmp_path):  # AC-40 (N)
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(SystemExit, match="state dir"):
        guard.startup_checks(mkcfg(tmp_path, state_dir=str(link)), **ok_kw())
    c = mkcfg(tmp_path, state_dir=str(real))
    (real / "audit.log").symlink_to("/etc/hosts")
    with pytest.raises(SystemExit, match="state dir"):
        guard.startup_checks(c, **ok_kw())


def test_ac40_ip_mode_off_warns_at_start(tmp_path, caplog):
    cfg = mkcfg(tmp_path, ip_mode="off")
    with caplog.at_level("WARNING", logger="wa_remote"):
        guard.startup_checks(cfg, **ok_kw())
    assert "NOT enforced" in caplog.text


# ---- audit and logging -------------------------------------------------------------------

def test_ac41_tool_call_audit_has_no_content(cfg, audit_file):  # AC-41
    resp = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {
        "content": [{"type": "text", "text": "HIDDENSECRET Family Group 15550001111"}],
        "structuredContent": {"result": [{"jid": "111111111-1@g.us", "name": "Family Group"}, {"truncated": True}]},
        "isError": False}}).encode()
    d = Dummy(resp)
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "list_chats", "arguments": {"query": "NEEDLEQUERY", "chat_jid": "111111111-1@g.us",
                                            "sender_phone_number": "15550001111"}}}).encode()
    r = run(call(guard.wrap(d, cfg), "POST", "/mcp", body=req,
                 headers=[("authorization", "Bearer wat_SECRETTOKEN")]))
    assert r["status"] == 200 and d.calls[0][2] == req
    text = audit_file.read_text()
    for s in FIXTURE_SECRETS:
        assert s not in text, s
    rec = [x for x in lines(audit_file) if x["event"] == "tool_call"][0]
    assert rec["tool"] == "list_chats" and rec["query_len"] == 11 and rec["items"] == 1  # trailing marker is not an item
    assert sorted(rec["arg_keys"]) == ["chat_jid", "query", "sender_phone_number"]
    assert rec["truncated"] is True and rec["status"] == 200 and rec["ip"] == OK_IP
    assert rec["bytes"] == len(resp) and rec["token"] == guard.hash_prefix("wat_SECRETTOKEN") and len(rec["token"]) == 8


def test_ac41_oauth_audit_fields_have_no_secrets(cfg, audit_file):  # AC-41
    g = guard.wrap(Dummy(), cfg)
    run(call(g, "POST", "/token", body=b"grant_type=authorization_code&code=CODESECRET123&client_id=abc&"
                                       b"client_secret=SHHH&code_verifier=VERIFIERSECRET&redirect_uri=https%3A%2F%2Fx"))
    run(call(g, "POST", "/token", body=b"grant_type=refresh_token&refresh_token=wrt_REFRESHSECRET",
             headers=[("authorization", "Basic " + __import__("base64").b64encode(b"cid1:BASICSECRET").decode())]))
    run(call(g, "GET", "/authorize", query=b"client_id=abc&redirect_uri=https%3A%2F%2Fclaude.ai%2Fcb&resource=x&state=STATESECRET"))
    run(call(g, "POST", "/consent", body=b"totp=123456&csrf=CSRFSECRET"))
    text = audit_file.read_text()
    for s in ["CODESECRET123", "SHHH", "VERIFIERSECRET", "wrt_", "REFRESHSECRET", "BASICSECRET", "STATESECRET",
              "123456", "CSRFSECRET"]:
        assert s not in text, s
    recs = lines(audit_file)
    tok = [r for r in recs if r.get("path") == "/token"]
    assert [(r["auth_method"], r["grant"], r["client_id"]) for r in tok] == [
        ("post", "authorization_code", "abc"), ("basic", "refresh_token", "cid1")]
    az = [r for r in recs if r.get("path") == "/authorize"][0]
    assert az["has_resource"] is True and az["redirect_uri"] == "https://claude.ai/cb"


def test_ac41_denials_audited_without_attacker_controlled_leaks(cfg, audit_file):  # AC-41
    g = guard.wrap(Dummy(), cfg)
    run(call(g, "POST", "/token", ip=BAD_IP))
    run(call(g, "POST", "/mcp", host="evil.example"))
    run(call(g, "POST", "/mcp", headers=[("origin", "https://evil.example")]))
    run(call(g, "GET", "/nope\"}{\"event\":\"forged"))
    ev = [r["event"] for r in lines(audit_file)]
    assert ev == ["ip_denied", "host_denied", "origin_denied", "request"]  # forged path stayed inside one JSON line


def test_audit_drops_unknown_fields_and_redacts_tokens(cfg, audit_file):
    guard.audit("consent_ok", client_id="c1", message="HIDDENSECRET", jid="123@s.whatsapp.net",
                reason="saw wat_ABCDEF and wrt_XYZ")
    rec = lines(audit_file)[-1]
    assert "message" not in rec and "jid" not in rec
    assert "wat_ABCDEF" not in rec["reason"] and "wrt_XYZ" not in rec["reason"]
    guard.audit("Bad Event!")
    assert lines(audit_file)[-1]["event"] == "bad_event"


def test_forwarding_header_diagnostics_off_by_default_and_on_when_enabled(tmp_path):
    for flag in (False, True):
        cfg = mkcfg(tmp_path, log_forwarding_headers=flag, state_dir=str(tmp_path / f"s{flag}"))
        guard.setup_logging(cfg)
        g = guard.wrap(Dummy(), cfg)
        run(call(g, "GET", "/.well-known/oauth-authorization-server", ip=BAD_IP,
                 headers=[("tailscale-user-login", "x@y"), ("authorization", "Bearer NOPE")]))
        run(call(g, "GET", "/mcp"))
        recs = [r for r in lines(cfg.state_path / "audit.log") if r["event"] == "forwarding_headers"]
        assert bool(recs) is flag
        if flag:
            assert len(recs) == 1 and recs[0]["headers"]["x-forwarded-for"] == BAD_IP
            assert "tailscale-user-login" in recs[0]["headers"] and "NOPE" not in json.dumps(recs)
        for h in list(guard._audit_log.handlers):
            guard._audit_log.removeHandler(h)
            h.close()


def test_forwarding_diagnostics_only_after_host_check(tmp_path):
    cfg = mkcfg(tmp_path, log_forwarding_headers=True)
    guard.setup_logging(cfg)
    g = guard.wrap(Dummy(), cfg)
    p = "/.well-known/oauth-authorization-server"
    assert run(call(g, "GET", p, host="evil.example", headers=[("tailscale-user-login", "ATTACKERTEXT")]))["status"] == 421
    assert run(call(g, "GET", p, host=None))["status"] == 421
    recs = lines(cfg.state_path / "audit.log")
    assert not [r for r in recs if r["event"] == "forwarding_headers"]
    assert "ATTACKERTEXT" not in (cfg.state_path / "audit.log").read_text()
    assert run(call(g, "GET", p))["status"] == 200
    assert len([r for r in lines(cfg.state_path / "audit.log") if r["event"] == "forwarding_headers"]) == 1


def test_ac45_log_files_0600_and_mcp_logger_warning(tmp_path, audit_file, cfg):  # AC-45
    old = os.umask(0o022)
    try:
        c = mkcfg(tmp_path, state_dir=str(tmp_path / "fresh"))
        guard.setup_logging(c)
        run(call(guard.wrap(Dummy(), c), "GET", "/mcp"))
        for n in ("audit.log", "server.log"):
            assert stat.S_IMODE((c.state_path / n).stat().st_mode) == 0o600, n
        assert stat.S_IMODE(c.state_path.stat().st_mode) == 0o700
    finally:
        os.umask(old)
    import logging
    assert logging.getLogger("mcp").getEffectiveLevel() >= logging.WARNING
    assert logging.getLogger("uvicorn").getEffectiveLevel() >= logging.WARNING


def test_ac45_rotation_keeps_0600(cfg):  # AC-45
    guard.setup_logging(cfg)
    h = guard._audit_log.handlers[-1]
    h.maxBytes = 200
    try:
        for _ in range(20):
            guard.audit("request", path="/x" * 50)
        files = list(cfg.state_path.glob("audit.log*"))
        assert len(files) > 1
        assert all(stat.S_IMODE(f.stat().st_mode) == 0o600 for f in files)
    finally:
        for hh in list(guard._audit_log.handlers):
            guard._audit_log.removeHandler(hh)
            hh.close()


def test_ac45_tool_call_arguments_not_in_logs(cfg, audit_file, capfd, caplog):  # AC-45
    """Checked against what the guard really writes: audit.log (must hold the tool_call, proving it logged),
    stdout/stderr and Python logging (what launchd would put in server.log). The sentinel query appears nowhere."""
    sentinel = "SENTINELQUERY-4f9a"
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "search_contacts", "arguments": {"query": sentinel}}}).encode()
    caplog.set_level("DEBUG")
    run(call(guard.wrap(Dummy(), cfg), "POST", "/mcp", body=req))

    async def boom(scope, receive, send):
        await receive()
        raise RuntimeError("failure mentioning " + sentinel)
    assert run(call(guard.wrap(boom, cfg), "POST", "/mcp", body=req))["status"] == 500
    out = capfd.readouterr()
    recs = lines(audit_file)
    assert [r["tool"] for r in recs if r["event"] == "tool_call"] == ["search_contacts"] * 2  # guard did log both
    assert any(r.get("status") == 500 for r in recs)
    blob = audit_file.read_text() + out.out + out.err + caplog.text + (cfg.state_path / "server.log").read_text()
    assert sentinel not in blob
    assert "unhandled RuntimeError" in caplog.text  # the failure itself was logged (type only)


# ---- kill switch -------------------------------------------------------------------------

def _stubs(tmp_path, ts_rc=0):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    log = tmp_path / "calls.log"
    for name, rc in (("tailscale", ts_rc), ("launchctl", 0)):
        p = bin_ / name
        p.write_text(f'#!/bin/bash\necho "{name} $*" >> "{log}"\nexit {rc}\n')
        p.chmod(0o755)
    py = bin_ / "fakepython"
    py.write_text(f'#!/bin/bash\necho "python cwd=$(basename "$PWD") state=$WA_STATE_DIR $*" >> "{log}"\nexit 0\n')
    py.chmod(0o755)
    return bin_, log, py


def _run_ks(tmp_path, bin_, py, state, *args):
    env = {"PATH": f"{bin_}:/usr/bin:/bin:/usr/sbin", "HOME": str(tmp_path), "WA_STATE_DIR": str(state),
           "KILLSWITCH_PYTHON": str(py)}
    return subprocess.run([str(ROOT / "scripts/killswitch.sh"), *args], env=env, capture_output=True, text=True,
                          timeout=60)


def test_ac42_killswitch_with_stubs(tmp_path):  # AC-42
    bin_, log, py = _stubs(tmp_path)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    db = sqlite3.connect(state / "auth.db")
    db.execute("create table tokens (token_hash text, status text)")
    db.execute("insert into tokens values ('a','active')")
    db.commit()
    db.close()
    r = _run_ks(tmp_path, bin_, py, state, "--purge-clients")
    assert r.returncode == 0, r.stdout + r.stderr
    calls = log.read_text().splitlines()
    assert calls[0] == "tailscale funnel --https=443 off"
    assert calls[1].startswith("launchctl bootout gui/") and calls[1].endswith("whatsapp-mcp-remote")
    assert f"python cwd=remote state={state} -m wa_remote.admin revoke-all --purge-clients" in calls[2]
    assert (state / "DISABLED").is_file() and stat.S_IMODE((state / "DISABLED").stat().st_mode) == 0o600
    assert json.loads((state / "audit.log").read_text().splitlines()[-1])["event"] == "kill_switch"
    assert "KILL SWITCH OK" in r.stdout and "active tokens: 1" in r.stdout  # stub revoke does not touch the db
    r2 = _run_ks(tmp_path, bin_, py, state)  # second run is clean
    assert r2.returncode == 0 and "KILL SWITCH OK" in r2.stdout
    assert (state / "DISABLED").is_file()


def test_ac42_killswitch_continues_after_failure_and_reports(tmp_path):  # AC-42
    bin_, log, py = _stubs(tmp_path, ts_rc=1)
    state = tmp_path / "state2"
    r = _run_ks(tmp_path, bin_, py, state)
    assert r.returncode == 1 and "INCOMPLETE" in r.stdout  # funnel-off failure is loud
    assert (state / "DISABLED").is_file()  # but every later step still ran
    assert "launchctl bootout" in log.read_text() and "revoke-all" in log.read_text()


# ---- plist -------------------------------------------------------------------------------

PLIST = ROOT / "deploy/com.local.whatsapp-mcp-remote.plist.example"


@pytest.mark.skipif(shutil.which("plutil") is None, reason="plutil not available (not macOS)")
def test_ac43_plist_passes_plutil_lint():  # AC-43
    r = subprocess.run(["plutil", "-lint", str(PLIST)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_ac43_plist_contents_and_no_secrets():  # AC-43
    d = plistlib.loads(PLIST.read_bytes())
    assert d["Label"] == "com.local.whatsapp-mcp-remote"
    assert d["ProgramArguments"][-2:] == ["-m", "wa_remote.app"]
    assert d["KeepAlive"] == {"SuccessfulExit": False} and d["Umask"] == 0o077 and d["RunAtLoad"] is True
    assert d["ThrottleInterval"] == 30 and d["ProcessType"] == "Background"
    for k in ("StandardOutPath", "StandardErrorPath"):  # both streams land in server.log inside the state dir
        assert d[k].endswith("/whatsapp-mcp-remote/server.log"), k
    assert d["WorkingDirectory"].endswith("/remote")
    assert set(d["EnvironmentVariables"]) == {"WA_REMOTE_CONFIG"}
    assert not {"Sockets", "inetdCompatibility", "SockServiceName"} & set(d)
    low = PLIST.read_text().lower()
    for word in ("secret", "token", "password", "totp", "0.0.0.0"):
        assert word not in low, word


# ---- kill switch: order, bound, sqlite fallback ----------------------------------------------

def test_ac42_kill_file_first_then_funnel_bounded_order(tmp_path):  # AC-42
    bin_, log, py = _stubs(tmp_path)
    state = tmp_path / "state"
    ts = bin_ / "tailscale"
    ts.write_text(f'#!/bin/bash\n[ -f "{state}/DISABLED" ] && echo "tailscale saw DISABLED $*" >> "{log}" '
                  f'|| echo "tailscale BEFORE DISABLED $*" >> "{log}"\nexit 0\n')
    r = _run_ks(tmp_path, bin_, py, state)
    assert r.returncode == 0, r.stdout
    assert log.read_text().splitlines()[0] == "tailscale saw DISABLED funnel --https=443 off"
    assert r.stdout.index("kill file") < r.stdout.index("funnel off")


def test_ac42_hanging_funnel_off_is_killed_and_reported(tmp_path):  # AC-42
    bin_, log, py = _stubs(tmp_path)
    state = tmp_path / "state"
    (bin_ / "tailscale").write_text(f'#!/bin/bash\necho "tailscale $*" >> "{log}"\n[ "$1" = funnel ] && '
                                    f'[ "$2" = status ] && exit 0\nexec sleep 60\n')
    env = {"PATH": f"{bin_}:/usr/bin:/bin:/usr/sbin", "HOME": str(tmp_path), "WA_STATE_DIR": str(state),
           "KILLSWITCH_PYTHON": str(py), "KILLSWITCH_FUNNEL_TIMEOUT": "1"}
    import time
    t0 = time.time()
    r = subprocess.run([str(ROOT / "scripts/killswitch.sh")], env=env, capture_output=True, text=True, timeout=30)
    assert time.time() - t0 < 15  # bounded: did not wait for the 60 s hang
    assert r.returncode == 1 and "TIMED OUT" in r.stdout and "INCOMPLETE" in r.stdout
    assert (state / "DISABLED").is_file()
    assert "launchctl bootout" in log.read_text() and "revoke-all" in log.read_text()  # later steps still ran


def _real_state_db(state):
    from wa_remote.store import Store
    s = Store(state / "auth.db")
    s.run("INSERT INTO families(family_id,client_id,created_at,max_expires_at) VALUES('f1','c',1,9999999999)")
    for i, kind in enumerate(("access", "refresh")):
        s.run("INSERT INTO tokens(token_hash,kind,family_id,client_id,scopes,expires_at,created_at) "
              "VALUES(?,?,?,?,?,?,?)", (f"h{i}", kind, "f1", "c", "whatsapp.read", 9999999999, 1))
    s.set_setting("dcr_open_until", "9999999999")
    s.close()


def test_ac42_revoke_all_failure_falls_back_to_sqlite(tmp_path):  # AC-42
    bin_, log, py = _stubs(tmp_path)
    py.write_text('#!/bin/bash\necho "config will not load" >&2\nexit 1\n')  # admin cannot start
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    _real_state_db(state)
    r = _run_ks(tmp_path, bin_, py, state)
    assert r.returncode == 0, r.stdout
    assert "falling back to direct sqlite" in r.stdout and "active tokens: 0" in r.stdout
    c = sqlite3.connect(state / "auth.db")
    assert c.execute("select count(*) from tokens where status!='revoked'").fetchone()[0] == 0
    assert c.execute("select revoked_at is not null from families").fetchone()[0] == 1
    assert c.execute("select value from settings where key='dcr_open_until'").fetchone()[0] == "0"
    c.close()


def test_ac42_both_revoke_paths_failing_is_loud(tmp_path):  # AC-42 (N)
    bin_, log, py = _stubs(tmp_path)
    py.write_text('#!/bin/bash\nexit 1\n')
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    (state / "auth.db").write_text("this is not a sqlite database")
    r = _run_ks(tmp_path, bin_, py, state)
    assert r.returncode == 1 and "INCOMPLETE" in r.stdout and (state / "DISABLED").is_file()


def test_ac42_real_admin_revoke_all_under_killswitch(tmp_path):  # AC-42: real python path, real config via WA_STATE_DIR
    bin_, log, _ = _stubs(tmp_path)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    _real_state_db(state)
    env = {"PATH": f"{bin_}:/usr/bin:/bin:/usr/sbin", "HOME": str(tmp_path), "WA_STATE_DIR": str(state),
           "WA_PUBLIC_HOST": HOST, "KILLSWITCH_PYTHON": str(ROOT / ".venv/bin/python")}
    r = subprocess.run([str(ROOT / "scripts/killswitch.sh")], env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "active tokens: 0" in r.stdout, r.stdout

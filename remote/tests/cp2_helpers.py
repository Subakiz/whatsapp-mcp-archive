"""CP2/CP3B test harness: real SDK app + provider + consent over httpx.ASGITransport, fake clock, injected TOTP secret."""
import base64
import hashlib
import re
import secrets
import time
from urllib.parse import parse_qs, urlparse

import httpx

from wa_remote import admin, consent, guard
from wa_remote import app as app_mod
from wa_remote import config as config_mod
from wa_remote.store import Store

HOST = "mac.test.ts.net"
BASE = f"https://{HOST}"
RESOURCE = f"{BASE}/mcp"
REDIRECT = "https://claude.ai/api/mcp/auth_callback"
CHATGPT_REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
SECRET = b"12345678901234567890"
MCP_HDRS = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}


class Clock:
    """Real time plus an offset, so SDK checks against time.time() stay consistent (only ever moves forward)."""

    def __init__(self):
        self.off = 0.0

    def __call__(self):
        return time.time() + self.off

    def advance(self, s):
        self.off += s

    def to_day_offset(self, secs_into_day):
        """Jump forward to the next UTC day start plus secs_into_day (stable calendar-day tests)."""
        now = time.time() + self.off
        self.off += (86400 - now % 86400) + secs_into_day


def pkce():
    v = secrets.token_urlsafe(48)
    return v, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")


class H:
    def __init__(self, tmp_path, *, full=False, ip=None, **cfg_over):
        """full=True serves app.build_full_app (guard outermost, as main() does); ip is the X-Forwarded-For value
        every request carries (what Tailscale Funnel would add)."""
        self.clock = Clock()
        self.ip = ip
        cfg_over.setdefault("openai_ip_file", None)
        self.cfg = config_mod.from_dict({"public_host": HOST, "state_dir": str(tmp_path / "state"), **cfg_over})
        self.store = Store(self.cfg.state_path / "auth.db", clock=self.clock)
        if full:
            guard.setup_logging(self.cfg)
            self.app = app_mod.build_full_app(self.cfg, env={}, store=self.store, totp_secret=SECRET)
        else:
            self.app = app_mod.build_app(self.cfg, env={}, store=self.store, totp_secret=SECRET)

    async def __aenter__(self):
        inner = getattr(self.app, "app", self.app)  # Guard.app is the SDK's Starlette app; uvicorn drives lifespan through the guard (AC-61)
        self._lc = inner.router.lifespan_context(inner)
        await self._lc.__aenter__()
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app, client=("127.0.0.1", 50000)),
                                      base_url=BASE, headers={"X-Forwarded-For": self.ip} if self.ip else {})
        return self

    async def __aexit__(self, *a):
        await self.http.aclose()
        await self._lc.__aexit__(*a)

    # -- clients
    def new_client(self, method="client_secret_post", provider="claude", name=None):
        return admin.create_client(self.store, self.cfg, name or f"test {provider}", method, provider=provider)

    def creds(self, cid, sec, method="client_secret_post", include_basic_client_id=False):
        if method == "client_secret_basic":
            hdr = {"Authorization": "Basic " + base64.b64encode(f"{cid}:{sec}".encode()).decode()}
            form = {"client_id": cid} if include_basic_client_id else {}
            return hdr, form
        return {}, {"client_id": cid, "client_secret": sec}

    # -- totp
    def code(self, offset_steps=0):
        """A valid code for a step later than any used so far (advances the clock one step first)."""
        self.clock.advance(30)
        return consent.hotp(SECRET, int(self.clock()) // 30 + offset_steps)

    def bad_code(self):
        good = {consent.hotp(SECRET, int(self.clock()) // 30 + d) for d in (-1, 0, 1)}
        return next(c for c in (f"{i:06d}" for i in range(1000)) if c not in good)

    # -- oauth steps
    async def start(self, cid, *, resource=RESOURCE, redirect=REDIRECT, state="st1", verifier=None, scope=None):
        v, ch = (verifier, None) if verifier else pkce()
        if verifier:
            ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")
        q = {"client_id": cid, "response_type": "code", "code_challenge": ch, "code_challenge_method": "S256",
             "state": state, "redirect_uri": redirect}
        if resource is not None:
            q["resource"] = resource
        if scope:
            q["scope"] = scope
        r = await self.http.get("/authorize", params=q)
        req = None
        loc = r.headers.get("location", "")
        if loc.startswith(BASE + "/consent"):
            req = parse_qs(urlparse(loc).query)["req"][0]
        return {"verifier": v, "resp": r, "req": req, "loc": loc}

    async def page(self, req):
        return await self.http.get("/consent", params={"req": req})

    @staticmethod
    def csrf_of(html):
        return re.search(r'name=csrf value="([^"]+)"', html).group(1)

    async def post_consent(self, req, csrf, code, action="approve", headers=None):
        hdr = {"Origin": BASE} if headers is None else headers
        return await self.http.post("/consent", data={"req": req, "csrf": csrf, "code": code, "action": action}, headers=hdr)

    async def approve(self, cid, **kw):
        """authorize + page + approve with a fresh valid code; returns (code, state, start-dict)."""
        s = await self.start(cid, **kw)
        assert s["req"], s["loc"]
        csrf = self.csrf_of((await self.page(s["req"])).text)
        r = await self.post_consent(s["req"], csrf, self.code())
        assert r.status_code == 303, r.text
        q = parse_qs(urlparse(r.headers["location"]).query)
        return q["code"][0], q.get("state", [None])[0], s

    async def token(self, cid, sec, code, verifier, redirect=REDIRECT, method="client_secret_post",
                    resource=RESOURCE):
        hdr, form = self.creds(cid, sec, method)
        data = {**form, "grant_type": "authorization_code", "code": code,
                "code_verifier": verifier, "redirect_uri": redirect}
        if resource is not None:
            data["resource"] = resource
        return await self.http.post("/token", data=data, headers=hdr)

    async def flow(self, cid, sec, method="client_secret_post", redirect=REDIRECT, resource=RESOURCE):
        code, _, s = await self.approve(cid, redirect=redirect, resource=resource)
        r = await self.token(cid, sec, code, s["verifier"], redirect=redirect, method=method, resource=resource)
        assert r.status_code == 200, r.text
        return {**r.json(), "code": code}

    async def refresh(self, cid, sec, rt, method="client_secret_post", resource=None):
        hdr, form = self.creds(cid, sec, method)
        data = {**form, "grant_type": "refresh_token", "refresh_token": rt}
        if resource is not None:
            data["resource"] = resource
        return await self.http.post("/token", data=data, headers=hdr)

    async def mcp(self, access, method="tools/list"):
        h = dict(MCP_HDRS)
        if access:
            h["Authorization"] = f"Bearer {access}"
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
        r = await self.http.post("/mcp", json=init, headers=h)
        if r.status_code != 200:
            return r
        return await self.http.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": method}, headers=h)

    async def register(self, **over):
        body = {"redirect_uris": [REDIRECT], "client_name": "dcr client", "token_endpoint_auth_method": "client_secret_post",
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], **over}
        return await self.http.post("/register", json=body)

    def open_dcr(self, minutes=10, provider="claude"):
        assert admin.main(
            ["open-dcr", "--minutes", str(minutes), "--provider", provider],
            cfg=self.cfg, store=self.store, out=lambda *_: None,
        ) == 0

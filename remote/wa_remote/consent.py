"""Consent page (GET/POST /consent) and RFC 6238 TOTP (stdlib only)."""
import base64
import hashlib
import hmac
import html
import re
import struct
import subprocess
from urllib.parse import urlparse

from mcp.server.auth.provider import construct_redirect_uri
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from .config import CHATGPT_REDIRECT_URI, CLAUDE_REDIRECT_URI, Config
from .store import SCOPE, Provider, audit

STEP_S = 30
_SERVICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


# ---- TOTP ---------------------------------------------------------------------------------------
def hotp(secret: bytes, counter: int) -> str:
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def totp_match(secret: bytes, code: str, now: float) -> int | None:
    """Matched step for steps now-1..now+1, else None. Code must be exactly 6 ASCII digits. Constant work."""
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    step, hit = int(now) // STEP_S, None
    for s in (step - 1, step, step + 1):
        if hmac.compare_digest(hotp(secret, s).encode(), code.encode()):
            hit = s
    return hit


def load_totp_secret(service: str) -> bytes:
    """Read the base32 secret from the login Keychain (once, at startup). Nothing secret in argv."""
    if not _SERVICE_RE.match(service):
        raise RuntimeError("bad keychain service name")
    r = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", service, "-a", "totp", "-w"],
                       capture_output=True, text=True, timeout=10)
    if r.returncode != 0 or not r.stdout.strip():
        raise RuntimeError("TOTP secret not readable from Keychain")
    return base64.b32decode(r.stdout.strip().upper())


# ---- page ---------------------------------------------------------------------------------------
def _age(sec: int) -> str:
    sec = max(0, int(sec))
    for unit, n in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if sec >= n:
            return f"{sec // n} {unit}{'s' if sec // n != 1 else ''}"
    return f"{sec} s"


def _provider_label(redirect_uri: str) -> str:
    if redirect_uri == CLAUDE_REDIRECT_URI:
        return "Claude"
    if redirect_uri == CHATGPT_REDIRECT_URI:
        return "ChatGPT"
    return urlparse(redirect_uri).netloc or "client"


def _origin_of(redirect_uri: str) -> str | None:
    u = urlparse(redirect_uri)
    if u.scheme == "https" and u.netloc:
        return f"{u.scheme}://{u.netloc}"
    return None


def _page(cfg: Config, body: str, status: int = 200, *, form_origin: str | None = None) -> HTMLResponse:
    form_action = f"'self' {form_origin}" if form_origin else "'self'"
    csp = (
        f"default-src 'none'; style-src 'unsafe-inline'; form-action {form_action}; "
        "frame-ancestors 'none'; base-uri 'none'"
    )
    doc = ("<!doctype html><html lang=en><head><meta charset=utf-8><title>Approve connection</title>"
           "<meta name=viewport content='width=device-width,initial-scale=1'>"
           "<style>body{font:16px system-ui;max-width:34em;margin:2em auto;padding:0 1em}"
           "dt{font-weight:600;margin-top:.6em}.warn{background:#fff3cd;padding:.7em;border-radius:6px}"
           "input[type=text]{font-size:1.4em;width:7em;letter-spacing:.2em}button{font-size:1em;padding:.5em 1.2em;margin-right:.5em}"
           "</style></head><body>" + body + "</body></html>")
    return HTMLResponse(doc, status_code=status, headers={
        "Content-Security-Policy": csp, "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


def _msg(cfg: Config, text: str, status: int) -> HTMLResponse:
    return _page(cfg, f"<h1>Connection request</h1><p>{html.escape(text)}</p>", status)


def _form(cfg: Config, p: dict, req: str, csrf: str, now: int, error: str | None = None) -> HTMLResponse:
    e = html.escape
    redirect_uri = p["params"]["redirect_uri"]
    provider_name = _provider_label(redirect_uri)
    callback_origin = _origin_of(redirect_uri)
    kind = "static (pre-registered)" if p["source"] == "static" else "dynamic registration (DCR)"
    err = f"<p class=warn><b>{e(error)}</b></p>" if error else ""
    body = (
        "<h1>Approve connection?</h1>" + err +
        f"<dl><dt>Verified provider</dt><dd>{e(provider_name)}</dd>"
        f"<dt>Client</dt><dd>{e(p['client_name'])}</dd><dt>Client type</dt><dd>{kind}</dd>"
        f"<dt>Client registered</dt><dd>registered {_age(now - p['client_at'])} ago</dd>"
        f"<dt>Request started</dt><dd>request started {_age(now - p['pending_at'])} ago</dd>"
        f"<dt>Redirects to</dt><dd>{e(urlparse(redirect_uri).netloc)}</dd>"
        f"<dt>Scope</dt><dd>{e(SCOPE)}</dd>"
        "<dt>Access</dt><dd>read WhatsApp group chats, private direct messages (DMs), message edits, "
        "retained deleted originals, and media attachments, read-only</dd></dl>"
        f"<p class=warn>Approve only if you clicked Connect in {e(provider_name)} in the last 2 minutes. "
        "If you did not, press Deny.</p>"
        "<form method=post action=/consent>"
        f"<input type=hidden name=req value=\"{e(req)}\"><input type=hidden name=csrf value=\"{e(csrf)}\">"
        "<p><label>Authenticator code <input type=text name=code inputmode=numeric autocomplete=one-time-code "
        "maxlength=6 pattern=\"[0-9]{6}\"></label></p>"
        "<button type=submit name=action value=approve>Approve</button>"
        "<button type=submit name=action value=deny>Deny</button></form>")
    return _page(cfg, body, form_origin=callback_origin)


def _redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


class Consent:
    def __init__(self, provider: Provider, cfg: Config, secret: bytes):
        self.p, self.cfg, self.secret = provider, cfg, secret

    async def handle(self, request: Request) -> Response:
        return await (self.post if request.method == "POST" else self.get)(request)

    def _view(self, req: str, error: str | None = None) -> Response:
        pend = self.p.pending(req)
        if pend is None:
            return _msg(self.cfg, "This request was not found or has expired. Start again from your connector.", 400)
        if self.p.s.totp_lock():
            return _msg(self.cfg, "Approval is locked after too many failed codes. Try again later.", 200)
        return _form(self.cfg, pend, req, self.p.issue_csrf(req), self.p.s.now(), error)

    async def get(self, request: Request) -> Response:
        return self._view(request.query_params.get("req", ""))

    async def _form_body(self, request: Request) -> dict[str, str] | None:
        if not request.headers.get("content-type", "").lower().startswith("application/x-www-form-urlencoded"):
            return None
        buf = b""
        async for chunk in request.stream():
            buf += chunk
            if len(buf) > self.cfg.body_max_oauth:
                return None
        from urllib.parse import parse_qs
        return {k: v[0] for k, v in parse_qs(buf.decode("utf-8", "replace"), keep_blank_values=True).items()}

    async def post(self, request: Request) -> Response:
        cfg, p = self.cfg, self.p
        origin = request.headers.get("origin")
        if origin is not None:
            ok = origin == cfg.issuer_url
        else:
            ok = request.headers.get("sec-fetch-site") == "same-origin"
        if not ok:
            audit("origin_denied", path="/consent")
            return Response("forbidden", status_code=403, headers={"Cache-Control": "no-store"})
        f = await self._form_body(request)
        if f is None:
            return Response("bad request", status_code=400)
        req = f.get("req", "")
        pend = p.pending(req)
        if pend is None:
            return _msg(cfg, "This request was not found or has expired. Start again from your connector.", 400)
        if not p.check_csrf(req, f.get("csrf", "")):
            audit("origin_denied", path="/consent", reason="csrf")
            return Response("forbidden", status_code=403, headers={"Cache-Control": "no-store"})
        params = pend["params"]
        if f.get("action") == "deny":
            p.deny(req)
            audit("consent_denied_by_user", client=pend["client_id"])
            return _redirect(
                construct_redirect_uri(
                    params["redirect_uri"],
                    error="access_denied",
                    state=params["state"],
                    iss=cfg.issuer_url,
                )
            )
        status = p.s.totp_attempt(lambda now: totp_match(self.secret, f.get("code", ""), now), cfg)
        if status == "ok":
            res = p.approve(req)
            if res is None:
                return _msg(cfg, "This request was not found or has expired. Start again from your connector.", 400)
            code, params = res
            return _redirect(
                construct_redirect_uri(
                    params["redirect_uri"],
                    code=code,
                    state=params["state"],
                    iss=cfg.issuer_url,
                )
            )
        audit({"bad": "totp_fail", "replay": "totp_replay", "locked": "totp_locked",
               "hard_locked": "totp_hard_locked"}[status], client=pend["client_id"])
        if status in ("bad", "replay") and (lock := p.s.totp_lock()):
            audit("totp_hard_locked" if lock == "hard_locked" else "totp_locked", client=pend["client_id"])
        if p.s.totp_lock():
            return _msg(cfg, "Approval is locked after too many failed codes. Try again later.", 200)
        return _form(cfg, pend, req, p.issue_csrf(req), p.s.now(), "Invalid code.")


def register(mcp, provider: Provider, cfg: Config, secret: bytes) -> None:
    """Mount /consent (unauthenticated by design: it is the owner's browser step)."""
    mcp.custom_route("/consent", ["GET", "POST"])(Consent(provider, cfg, secret).handle)

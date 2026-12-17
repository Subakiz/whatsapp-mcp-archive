"""Remote WhatsApp MCP server entry point: python -m wa_remote.app

Tools over streamable HTTP on 127.0.0.1. Normal mode: OAuth (store.Provider) plus the /consent page, public_host
required. Dev mode (WA_DEV_NOAUTH=1, public_host unset, loopback hosts only): no auth, refuses X-Forwarded-For.
"""
import base64
import binascii
import json
import os
import re
import sys
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

from . import config as config_mod
from . import consent, guard, tools
from .config import BIND_HOST, Config
from .store import SCOPE, Provider, Store, _norm

UVICORN_KW = dict(proxy_headers=False, server_header=False, date_header=False, access_log=False,
                limit_concurrency=32, timeout_keep_alive=5, log_level="warning")
_LOOPBACK_HOST = re.compile(r"^(127\.0\.0\.1|localhost)(:[0-9]{1,5})?$")


def dev_noauth(cfg: Config, env: dict | None = None) -> bool:
    """True only for the explicit dev flag with no public host. A set flag plus a public_host is an error."""
    env = os.environ if env is None else env
    if env.get("WA_DEV_NOAUTH") != "1":
        return False
    if cfg.public_host:
        raise SystemExit("refusing: WA_DEV_NOAUTH=1 together with public_host (no-auth must never be public)")
    if not all(_LOOPBACK_HOST.match(h) for h in cfg.allowed_hosts):
        raise SystemExit("refusing: WA_DEV_NOAUTH=1 requires every allowed_hosts entry to be 127.0.0.1 or localhost")
    return True


class DevNoForwarded:
    """Dev mode only: Funnel always adds X-Forwarded-For, so any request carrying it is refused (403)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and any(k.lower() == b"x-forwarded-for" for k, _ in scope["headers"]):
            await send({"type": "http.response.start", "status": 403,
                        "headers": [(b"content-type", b"text/plain"), (b"content-length", b"9")]})
            await send({"type": "http.response.body", "body": b"forbidden"})
            return
        await self.app(scope, receive, send)


class _OAuthCompatMiddleware:
    """RFC 9207 issuer identification, exact issuer equality, Basic auth client_id compat, and /token resource validation."""

    def __init__(self, app, *, cfg: Config, provider: Provider):
        self.app = app
        self.cfg = cfg
        self.provider = provider
        self.authenticator = ClientAuthenticator(provider)
        self.allowed_redirects = set(cfg.allowed_redirect_uris)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope["path"]
        method = scope["method"]

        if method == "GET" and path in (
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-protected-resource/mcp",
        ):
            return await self._handle_metadata(path, scope, receive, send)

        if path == "/authorize":
            return await self._handle_authorize(scope, receive, send)

        if method == "POST" and path in ("/token", "/revoke"):
            return await self._handle_token_or_revoke(path, scope, receive, send)

        return await self.app(scope, receive, send)

    async def _handle_metadata(self, path: str, scope, receive, send):
        start_msg: dict | None = None
        chunks: list[bytes] = []

        async def capture(msg):
            nonlocal start_msg
            if msg["type"] == "http.response.start":
                start_msg = msg
            elif msg["type"] == "http.response.body":
                chunks.append(msg.get("body", b""))

        await self.app(scope, receive, capture)
        if start_msg is None:
            return
        body = b"".join(chunks)
        headers = list(start_msg["headers"])
        if start_msg["status"] == 200 and body:
            try:
                data = json.loads(body.decode("utf-8"))
                if isinstance(data, dict):
                    if path == "/.well-known/oauth-authorization-server":
                        data["issuer"] = self.cfg.issuer_url
                        data["authorization_response_iss_parameter_supported"] = True
                    else:
                        data["authorization_servers"] = [self.cfg.issuer_url]
                    body = json.dumps(data, separators=(",", ":")).encode("utf-8")
                    headers = [(k, v) for k, v in headers if k.lower() != b"content-length"]
                    headers.append((b"content-length", str(len(body)).encode()))
            except (UnicodeDecodeError, ValueError):
                pass
        await send({**start_msg, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def _handle_authorize(self, scope, receive, send):
        issuer = self.cfg.issuer_url
        allowed = self.allowed_redirects

        async def rewrite_redirect(msg):
            if msg["type"] == "http.response.start" and msg["status"] in (302, 303, 307, 308):
                new_hdrs = []
                for k, v in msg["headers"]:
                    if k.lower() == b"location":
                        loc = v.decode("latin-1")
                        parsed = urlparse(loc)
                        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
                        if base in allowed:
                            q = parse_qsl(parsed.query, keep_blank_values=True)
                            if not any(qk == "iss" for qk, _ in q):
                                q.append(("iss", issuer))
                                loc = urlunparse(parsed._replace(query=urlencode(q)))
                                v = loc.encode("latin-1")
                    new_hdrs.append((k, v))
                msg = {**msg, "headers": new_hdrs}
            await send(msg)

        await self.app(scope, receive, rewrite_redirect)

    @staticmethod
    async def _read_body(receive) -> bytes:
        buf = bytearray()
        while True:
            m = await receive()
            if m["type"] == "http.disconnect":
                break
            buf.extend(m.get("body", b""))
            if not m.get("more_body"):
                break
        return bytes(buf)

    @staticmethod
    def _extract_basic_client_id(auth_header: str) -> str | None:
        if not auth_header.lower().startswith("basic "):
            return None
        try:
            decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
            if ":" not in decoded:
                return None
            raw_cid, _ = decoded.split(":", 1)
            cid = unquote(raw_cid)
            return cid if cid else None
        except (ValueError, UnicodeDecodeError, binascii.Error):
            return None

    async def _handle_token_or_revoke(self, path: str, scope, receive, send):
        body = await self._read_body(receive)
        raw_hdrs = list(scope.get("headers") or [])
        auth_val = ""
        ct_vals: list[str] = []
        for k, v in raw_hdrs:
            kl = k.lower()
            if kl == b"authorization":
                auth_val = v.decode("latin-1")
            elif kl == b"content-type":
                ct_vals.append(v.decode("latin-1"))

        if (
            len(ct_vals) != 1
            or ct_vals[0].split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded"
        ):
            resp = JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "content-type must be application/x-www-form-urlencoded",
                },
                status_code=400,
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
            return await resp(scope, receive, send)

        pairs: list[tuple[str, str]] = []
        if body:
            pairs = parse_qsl(body.decode("latin-1"), keep_blank_values=True)

        # Work around mcp SDK client_auth.py quirk: client_secret_basic requires client_id in form body too.
        basic_cid = self._extract_basic_client_id(auth_val)
        modified_hdrs = raw_hdrs
        if basic_cid is not None:
            # Normalize scheme casing ("basic " -> "Basic ") for SDK's case-sensitive check.
            if auth_val.lower().startswith("basic ") and not auth_val.startswith("Basic "):
                modified_hdrs = [
                    (k, (b"Basic " + v[6:]) if k.lower() == b"authorization" else v)
                    for k, v in modified_hdrs
                ]
            changed = False
            if not any(k == "client_id" for k, _ in pairs):
                pairs.append(("client_id", basic_cid))
                changed = True
            # SDK RevocationRequest declares `client_secret: str | None` without a default (= None).
            if path == "/revoke" and not any(k == "client_secret" for k, _ in pairs):
                pairs.append(("client_secret", ""))
                changed = True
            if changed:
                body = urlencode(pairs).encode("utf-8")
                modified_hdrs = [(k, v) for k, v in modified_hdrs if k.lower() != b"content-length"]
                modified_hdrs.append((b"content-length", str(len(body)).encode()))

        mod_scope = {**scope, "headers": modified_hdrs}

        def make_replay():
            sent = False

            async def _recv():
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.request", "body": b"", "more_body": False}

            return _recv

        # Authenticate client first so invalid credentials always return 401 invalid_client on both /token and /revoke.
        req = Request(mod_scope, make_replay())
        try:
            await self.authenticator.authenticate_request(req)
        except AuthenticationError as e:
            resp = JSONResponse(
                {"error": "invalid_client", "error_description": e.message},
                status_code=401,
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )
            return await resp(mod_scope, receive, send)

        resources = [v for k, v in pairs if k == "resource"]
        want = _norm(self.cfg.resource_url)

        if path == "/token":
            # Reject missing or duplicate grant_type before resource validation or token exchange.
            grant_types = [v for k, v in pairs if k == "grant_type"]
            if len(grant_types) != 1 or not grant_types[0]:
                resp = JSONResponse(
                    {
                        "error": "invalid_request",
                        "error_description": "missing or duplicate grant_type parameter",
                    },
                    status_code=400,
                    headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
                )
                return await resp(mod_scope, receive, send)
            grant_type = grant_types[0]

            # Explicit RFC 8707 resource validation before token exchange / code consumption.
            err_desc: str | None = None
            if len(resources) > 1:
                err_desc = "duplicate resource parameter"
            elif resources:
                if not resources[0] or _norm(resources[0]) != want:
                    err_desc = "unknown resource"
            elif grant_type == "authorization_code" and self.cfg.require_resource:
                err_desc = "resource parameter required"

            if err_desc is not None:
                resp = JSONResponse(
                    {"error": "invalid_target", "error_description": err_desc},
                    status_code=400,
                    headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
                )
                return await resp(mod_scope, receive, send)
        elif path == "/revoke":
            # Validate resource on /revoke whenever supplied (reject empty, duplicate, or mismatched resource).
            err_desc = None
            if len(resources) > 1:
                err_desc = "duplicate resource parameter"
            elif resources:
                if not resources[0] or _norm(resources[0]) != want:
                    err_desc = "unknown resource"

            if err_desc is not None:
                resp = JSONResponse(
                    {"error": "invalid_target", "error_description": err_desc},
                    status_code=400,
                    headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
                )
                return await resp(mod_scope, receive, send)

        return await self.app(mod_scope, make_replay(), send)


def build_app(cfg: Config, env: dict | None = None, *, store: Store | None = None,
              totp_secret: bytes | None = None):
    """Return the Starlette ASGI app: dev no-auth mode, or OAuth with consent (store/totp_secret injectable for tests)."""
    if dev_noauth(cfg, env):
        mcp = MCPServer("whatsapp")
        tools.register(mcp, cfg)
        app = _http_app(mcp, cfg)
        app.add_middleware(DevNoForwarded)
        return app
    if not cfg.public_host:
        raise SystemExit("refusing: public_host is required (or WA_DEV_NOAUTH=1 for local dev)")
    store = store or Store(cfg.state_path / "auth.db")
    store.prune(cfg.pending_ttl_s)
    if totp_secret is None:
        try:
            totp_secret = consent.load_totp_secret(cfg.totp_keychain_service)
        except Exception as e:
            raise SystemExit(f"refusing: {e}")
    provider = Provider(store, cfg)
    mcp = MCPServer(
        "whatsapp", auth_server_provider=provider,
        auth=AuthSettings(
            issuer_url=cfg.issuer_url, resource_server_url=cfg.resource_url,
            client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]),
            revocation_options=RevocationOptions(enabled=True), required_scopes=[SCOPE], validate_token_resource=True))
    tools.register(mcp, cfg)
    consent.register(mcp, provider, cfg, totp_secret)
    app = _http_app(mcp, cfg)
    app.add_middleware(_OAuthCompatMiddleware, cfg=cfg, provider=provider)
    return app


def build_full_app(cfg: Config, env: dict | None = None, *, store: Store | None = None,
                   totp_secret: bytes | None = None):
    """What main() serves: build_app wrapped by the guard as the OUTERMOST layer.
    Dev no-auth mode (loopback only, no public_host) stays unwrapped: it has no IP/Host story to guard."""
    app = build_app(cfg, env, store=store, totp_secret=totp_secret)
    return app if dev_noauth(cfg, env) else guard.wrap(app, cfg)


def _http_app(mcp: MCPServer, cfg: Config):
    return mcp.streamable_http_app(
        json_response=True,
        stateless_http=True,
        max_request_body_size=cfg.body_max_mcp,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=list(cfg.allowed_hosts),
            allowed_origins=list(cfg.allowed_origins),
        ),
        host=BIND_HOST,
    )


def main(host: str = BIND_HOST) -> None:
    import uvicorn

    if host != BIND_HOST:
        raise SystemExit(f"refusing to bind {host}: only {BIND_HOST} is allowed")
    cfg = config_mod.load()
    if dev_noauth(cfg):
        app = build_full_app(cfg)
        tools.scope_selfcheck()
    else:
        guard.setup_logging(cfg)  # state dir 0700, audit.log/server.log 0600, mcp/uvicorn loggers at WARNING
        secret: dict[str, bytes] = {}

        def reader(service: str) -> str:  # one Keychain read, shared by the startup check and the consent page
            secret["v"] = consent.load_totp_secret(service)
            return base64.b32encode(secret["v"]).decode()

        guard.startup_checks(cfg, host, totp_reader=reader)  # DISABLED present: exits 0 here
        app = build_full_app(cfg, totp_secret=secret["v"])  # also prunes expired rows in auth.db
    uvicorn.run(app, host=host, port=cfg.port, **UVICORN_KW)


if __name__ == "__main__":
    sys.exit(main())

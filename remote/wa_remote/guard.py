"""Outermost ASGI guard (kill file, path/method allowlist, Host, Origin, client IP, rate limits, body caps,
response headers) plus the audit logger and startup checks. See PLAN.md sections 7, 7.1, 7.2.

Public API: wrap(app, cfg) -> asgi app, setup_logging(cfg), audit(event, **fields), startup_checks(cfg).
Fail closed: any ambiguity in the client IP means "unknown", which is denied on allowlisted paths.
"""
import base64
import hashlib
import ipaddress
import json
import logging
import logging.handlers
import math
import os
import re
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from urllib.parse import parse_qs, unquote

import anyio

from . import ip_ranges
from .config import BIND_HOST, Config
from .media import MEDIA_AUDIT_CTX

KILL_FILE = "DISABLED"
LOOPBACK = ("127.0.0.1", "::1")
BODY_READ_TIMEOUT_S = 10
CAPTURE_MAX = 100_000  # max response bytes kept to count ordinary tool-call result items

ROUTES = {
    "/.well-known/oauth-protected-resource/mcp": frozenset({"GET"}),
    "/.well-known/oauth-authorization-server": frozenset({"GET"}),
    "/authorize": frozenset({"GET", "POST"}),
    "/consent": frozenset({"GET", "POST"}),
    "/token": frozenset({"POST"}),
    "/register": frozenset({"POST"}),
    "/revoke": frozenset({"POST"}),
    "/mcp": frozenset({"GET", "POST", "DELETE"}),
}
IP_ENFORCED = ("/mcp", "/token", "/register", "/revoke")  # plus everything under /.well-known/
NO_STORE = ("/authorize", "/consent", "/token", "/register", "/revoke", "/mcp")
SEC_HEADERS = {
    b"x-content-type-options": b"nosniff",
    b"referrer-policy": b"same-origin",  # no-referrer makes browsers send "Origin: null" on form POSTs
    b"strict-transport-security": b"max-age=31536000",
}
FWD_LOG = ("x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded", "x-real-ip", "host")

# ---- audit log -----------------------------------------------------------------------------

_audit_log = logging.getLogger("wa_remote.audit")
_audit_log.propagate = False
_audit_log.setLevel(logging.INFO)
_audit_log.addHandler(logging.NullHandler())
_log = logging.getLogger("wa_remote")

# Only these keys can ever reach audit.log; anything else a caller passes is dropped.
AUDIT_KEYS = frozenset({
    "ip", "path", "method", "status", "latency_ms", "client_id", "family", "token", "tool", "arg_keys",
    "query_len", "items", "bytes", "truncated", "is_error", "auth_method", "grant", "redirect_uri",
    "has_resource", "headers", "reason", "count", "ip_mode", "client", "minutes",
    "provider", "media_output", "media_kind", "media_status",
})
_EVENT_RE = re.compile(r"^[a-z_]{1,40}$")
_SECRET_RE = re.compile(r"\b(?:wat|wrt)_[A-Za-z0-9_-]+")


def hash_prefix(secret: str) -> str:
    """8-hex prefix of sha256, matching the hash the store keeps; never log the secret itself."""
    return hashlib.sha256(secret.encode()).hexdigest()[:8]


def _clean(v, depth=0):
    if isinstance(v, bool) or v is None or isinstance(v, (int, float)):
        return v
    if isinstance(v, str):
        return _SECRET_RE.sub("[redacted]", v[:200])
    if isinstance(v, (list, tuple)) and depth < 2:
        return [_clean(x, depth + 1) for x in list(v)[:20]]
    if isinstance(v, dict) and depth < 2:
        return {str(k)[:40]: _clean(x, depth + 1) for k, x in list(v.items())[:20]}
    return "?"


def audit(event: str, **fields) -> None:
    """Write one JSON line to audit.log (no-op until setup_logging). Unknown field names are dropped."""
    if not _EVENT_RE.match(event):
        event = "bad_event"
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "event": event}
    for k, v in fields.items():
        if k in AUDIT_KEYS and v is not None:
            rec[k] = _clean(v)
    _audit_log.info(json.dumps(rec, separators=(",", ":")))


class _PrivateRotatingHandler(logging.handlers.RotatingFileHandler):
    """Rotating file whose files are always created 0600."""

    def _open(self):
        fd = os.open(self.baseFilename, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.fchmod(fd, 0o600)
        return os.fdopen(fd, "a", encoding="utf-8")


def setup_logging(cfg: Config) -> None:
    """State dir 0700, audit.log and server.log 0600, mcp/uvicorn loggers at WARNING. Idempotent."""
    d = cfg.state_path
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    if stat.S_ISLNK(os.lstat(d).st_mode):
        raise SystemExit(f"refusing to start: {d} is a symlink")
    os.chmod(d, 0o700)
    for name in ("mcp", "uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).setLevel(logging.WARNING)
    server_log = d / "server.log"
    try:
        os.close(os.open(server_log, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600))
    except OSError:
        raise SystemExit(f"refusing to start: {server_log} is a symlink or unwritable")
    if stat.S_ISLNK(os.lstat(server_log).st_mode):
        raise SystemExit(f"refusing to start: {server_log} is a symlink")
    os.chmod(server_log, 0o600)
    for h in list(_audit_log.handlers):
        _audit_log.removeHandler(h)
        h.close()
    h = _PrivateRotatingHandler(d / "audit.log", maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(message)s"))
    _audit_log.addHandler(h)


# ---- startup checks ------------------------------------------------------------------------

def _refuse(msg: str):
    raise SystemExit(f"refusing to start: {msg}")


def read_totp_secret(service: str) -> str:
    """Read the TOTP secret from the login Keychain (stdout only; nothing on argv but the item name)."""
    r = subprocess.run(["/usr/bin/security", "find-generic-password", "-s", service, "-a", "totp", "-w"],
                       capture_output=True, text=True, timeout=10)
    if r.returncode != 0 or not r.stdout.strip():
        raise RuntimeError("no secret")
    return r.stdout.strip()


def _check_totp(cfg: Config, reader) -> None:
    try:
        s = reader(cfg.totp_keychain_service)
        raw = base64.b32decode(s.strip().upper() + "=" * (-len(s.strip()) % 8))
        if len(raw) < 10:
            raise ValueError
    except Exception:
        _refuse("TOTP secret missing or malformed in Keychain")


def _check_state(cfg: Config) -> None:
    d = cfg.state_path
    try:
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
            raise PermissionError("state dir not a real directory owned by this user")
        if st.st_mode & 0o077:
            os.chmod(d, 0o700)
            if os.lstat(d).st_mode & 0o077:
                raise PermissionError("state dir permissions")
        for e in os.scandir(d):
            fst = e.stat(follow_symlinks=False)
            if not stat.S_ISREG(fst.st_mode) or fst.st_uid != os.getuid():
                raise PermissionError(f"unexpected state entry {e.name}")
            if fst.st_mode & 0o077:
                os.chmod(e.path, 0o600)
                if os.lstat(e.path).st_mode & 0o077:
                    raise PermissionError(f"permissions on {e.name}")
    except OSError as e:
        _refuse(f"state dir check failed ({type(e).__name__}: {e})")


def startup_checks(cfg: Config, host: str = BIND_HOST, *, totp_reader=read_totp_secret, scope_check=None) -> None:
    """Fail closed. DISABLED present = exit 0 (launchd KeepAlive SuccessfulExit=false does not respawn)."""
    if (cfg.state_path / KILL_FILE).exists():
        print("kill file present; not starting", file=sys.stderr)
        raise SystemExit(0)
    if host != BIND_HOST:
        _refuse(f"bind host must be {BIND_HOST}, got {host!r}")
    if not cfg.public_host or not str(cfg.issuer_url).startswith("https://"):
        _refuse("issuer must be https with a public_host")
    _check_state(cfg)
    if cfg.ip_mode == "enforce":
        try:
            ip_ranges.load_allowed_networks(cfg)
        except Exception as e:
            _refuse(f"ip_allowlist / openai_ip_file invalid while ip_mode=enforce ({type(e).__name__})")
    else:
        _log.warning("ip_mode=off: client IP allowlist is NOT enforced")
    _check_totp(cfg, totp_reader)
    if scope_check is None:
        from . import tools
        scope_check = tools.scope_selfcheck
    try:
        scope_check()
    except Exception as e:
        _refuse(f"data scope self-check failed ({type(e).__name__})")
    audit("startup", ip_mode=cfg.ip_mode)


# ---- middleware ----------------------------------------------------------------------------

class _Buckets:
    """In-memory token buckets keyed by string; capacity per window, refilled continuously."""

    def __init__(self, capacity: int, window_s: float, clock, max_keys: int = 10000):
        self.cap, self.rate, self.clock, self.max_keys = capacity, capacity / window_s, clock, max_keys
        self.b: dict[str, list[float]] = {}  # insertion order = recency (touched keys are re-inserted last)
        self.swept = -math.inf

    def _evict(self, now: float) -> None:
        """Make room for one new key: drop fully refilled (idle) entries, then the oldest. Never clear()."""
        if now - self.swept >= 1:
            self.swept = now
            for k in [k for k, (t, last) in self.b.items() if t + (now - last) * self.rate >= self.cap]:
                del self.b[k]
        while len(self.b) >= self.max_keys:
            del self.b[next(iter(self.b))]

    def take(self, key: str) -> int:
        """0 if allowed, else seconds to wait (>=1)."""
        now = self.clock()
        cur = self.b.pop(key, None)
        if cur is None:
            if len(self.b) >= self.max_keys:
                self._evict(now)
            tok = float(self.cap)
        else:
            tok = min(float(self.cap), cur[0] + (now - cur[1]) * self.rate)
        if tok >= 1:
            self.b[key] = [tok - 1, now]
            return 0
        self.b[key] = [tok, now]
        return max(1, math.ceil((1 - tok) / self.rate))


def resolve_client_ip(scope, headers: list, header_name: str) -> str | None:
    """PLAN 7.1: header trusted only from a loopback peer; exactly one value, one entry, valid IPv4."""
    peer = scope.get("client")
    if not peer or peer[0] not in LOOPBACK:
        return None
    want = header_name.lower().encode()
    if any(k in (b"forwarded", b"x-real-ip") and k != want for k, _ in headers):
        return None
    vals = [v for k, v in headers if k == want]
    if len(vals) != 1:
        return None
    try:
        raw = vals[0].decode("ascii").strip()
        if "," in raw:
            return None
        return str(ipaddress.IPv4Address(raw))
    except ValueError:
        return None


class Guard:
    def __init__(self, app, cfg: Config, clock=time.monotonic):
        self.app, self.cfg, self.clock = app, cfg, clock
        self.nets = ip_ranges.load_allowed_networks(cfg) if cfg.ip_mode == "enforce" else []
        self.hosts = {h.lower() for h in cfg.allowed_hosts}
        self.origins = set(cfg.allowed_origins)
        self.ip_bucket = _Buckets(cfg.rate_per_ip_per_min, 60, clock)
        self.consent_bucket = _Buckets(cfg.consent_post_per_ip_per_min, 60, clock)
        self.register_bucket = _Buckets(cfg.register_per_hour, 3600, clock)
        self.kill_path = cfg.state_path / KILL_FILE
        self.n_off = 0

    # -- helpers
    def _body_cap(self, path):
        return self.cfg.body_max_mcp if path == "/mcp" else self.cfg.body_max_oauth

    async def _reply(self, send, status, body=b"", extra=()):
        await send({"type": "http.response.start", "status": status, "headers": [
            (b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(body)).encode()),
            (b"cache-control", b"no-store"), *extra]})
        await send({"type": "http.response.body", "body": body})

    def _secure(self, send, path, box):
        no_store = path in NO_STORE

        async def s(msg):
            if msg["type"] == "http.response.start":
                box["status"] = msg["status"]
                drop = set(SEC_HEADERS) | ({b"cache-control"} if no_store else set())
                hdrs = [(k, v) for k, v in msg["headers"] if k.lower() not in drop]
                hdrs += list(SEC_HEADERS.items())
                if no_store:
                    hdrs.append((b"cache-control", b"no-store"))
                msg = {**msg, "headers": hdrs}
            elif msg["type"] == "http.response.body":
                chunk = msg.get("body", b"")
                cur_bytes = box.get("bytes", 0)
                if box.get("capture") is not None:
                    if cur_bytes + len(chunk) > CAPTURE_MAX:
                        box["capture"] = None
                        box["overflow"] = True
                    else:
                        box["capture"].append(chunk)
                box["bytes"] = cur_bytes + len(chunk)
            await send(msg)
        return s

    # -- main
    async def __call__(self, scope, receive, send):
        t = scope["type"]
        if t == "lifespan":
            return await self.app(scope, receive, send)
        if t != "http":
            if t == "websocket":
                await receive()
                await send({"type": "websocket.close", "code": 1008})
            return
        t0 = time.perf_counter()
        path, method = scope["path"], scope["method"]
        box: dict = {"status": 0, "bytes": 0, "capture": None, "overflow": False}
        send = self._secure(send, path, box)
        raw = scope.get("headers", [])
        h: dict[str, list[str]] = {}
        for k, v in raw:
            h.setdefault(k.decode("latin-1").lower(), []).append(v.decode("latin-1"))
        ip = None

        async def deny(status, event, reason=None, extra=(), body=b""):
            await self._reply(send, status, body or {403: b"forbidden", 404: b"not found", 421: b"misdirected",
                                                     429: b"too many requests", 503: b"disabled"}.get(status, b"error"), extra)
            audit(event, ip=ip or "unknown", path=path[:100], method=method[:10], status=status, reason=reason,
                  latency_ms=round((time.perf_counter() - t0) * 1000))

        # 1 kill file: only "definitely absent" lets the request through; any other stat error fails closed
        try:
            os.stat(self.kill_path)
            return await deny(503, "request", "disabled")
        except FileNotFoundError:
            pass
        except OSError:
            return await deny(503, "request", "kill_file_unreadable")
        # 2 path and method
        if method not in ROUTES.get(path, ()):
            return await deny(404, "request", "not_allowed")
        ip = resolve_client_ip(scope, raw, self.cfg.client_ip_header)
        # 3 host
        hosts = h.get("host", [])
        if len(hosts) != 1 or hosts[0].lower() not in self.hosts:
            return await deny(421, "host_denied")
        # forwarding diagnostics (verification only, well-known paths only, never for a bad Host)
        if self.cfg.log_forwarding_headers and path.startswith("/.well-known/"):
            fh = {n: " | ".join(h[n]) for n in FWD_LOG if n in h}
            fh.update({n: " | ".join(v) for n, v in h.items() if n.startswith("tailscale-")})
            fh["peer"] = (scope.get("client") or ["?"])[0]
            audit("forwarding_headers", path=path, headers=fh)
        # 4 origin
        if "origin" in h and (len(h["origin"]) != 1 or h["origin"][0] not in self.origins):
            return await deny(403, "origin_denied")
        # 5 client ip
        if self.nets and (path in IP_ENFORCED or path.startswith("/.well-known/")):
            if ip is None or not any(ipaddress.ip_address(ip) in n for n in self.nets):
                return await deny(403, "ip_denied", "unresolved" if ip is None else "not_allowlisted")
        if self.cfg.ip_mode != "enforce":
            self.n_off += 1
            if self.n_off % 100 == 1:
                _log.warning("ip_mode=off: client IP allowlist is NOT enforced")
        # 6 rate limits
        key = ip or "unknown"
        if method == "POST" and path == "/consent":
            wait = self.consent_bucket.take(key)
        else:
            wait = self.ip_bucket.take(key)
        if not wait and method == "POST" and path == "/register":
            wait = self.register_bucket.take("global")
        if wait:
            return await deny(429, "rate_limited", extra=[(b"retry-after", str(wait).encode())])
        # 7 body cap (declared, then streamed)
        cap = self._body_cap(path)
        cl = h.get("content-length", [])
        if len(cl) > 1 or (cl and (not cl[0].isascii() or not cl[0].isdigit() or len(cl[0]) > 12)):
            return await deny(400, "request", "bad_content_length")
        if cl and int(cl[0]) > cap:
            return await deny(413, "body_too_large", "declared")
        chunks, n = [], 0
        try:
            with anyio.fail_after(BODY_READ_TIMEOUT_S):
                while True:
                    m = await receive()
                    if m["type"] == "http.disconnect":
                        return
                    b = m.get("body", b"")
                    n += len(b)
                    if n > cap:
                        return await deny(413, "body_too_large", "streamed")
                    chunks.append(b)
                    if not m.get("more_body"):
                        break
        except TimeoutError:
            return await deny(408, "request", "body_timeout")
        body = b"".join(chunks)
        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        info = self._peek(path, method, h, scope.get("query_string", b""), body)
        is_media_tool = info.get("tool") == "get_media"
        if info.get("tool") and not is_media_tool:
            box["capture"] = []
        media_stats: dict | None = None
        media_ctx_token = None
        if is_media_tool:
            media_stats = {}
            media_ctx_token = MEDIA_AUDIT_CTX.set(media_stats)
        try:
            await self.app(scope, replay, send)
        except Exception as e:
            _log.error("unhandled %s on %s", type(e).__name__, path)  # type only: messages may hold content
            if box["status"] == 0:
                await self._reply(send, 500, b"internal error")
            else:
                raise
        finally:
            if media_ctx_token is not None:
                MEDIA_AUDIT_CTX.reset(media_ctx_token)
        fields = dict(info)
        if is_media_tool:
            fields["bytes"] = box["bytes"]
            if media_stats:
                for k in ("media_output", "media_kind", "media_status", "is_error", "truncated"):
                    if k in media_stats:
                        fields[k] = media_stats[k]
        elif info.get("tool"):
            fields.update(self._result_stats(box))
        audit("tool_call" if info.get("tool") else "request", ip=key, path=path, method=method,
              status=box["status"], latency_ms=round((time.perf_counter() - t0) * 1000), **fields)

    @staticmethod
    def _result_stats(box) -> dict:
        out: dict = {"bytes": box["bytes"]}
        if box.get("overflow") or box.get("capture") is None:
            return out
        data = b"".join(box["capture"] or [])
        try:
            res = json.loads(data).get("result", {})
            out["is_error"] = bool(res.get("isError"))
            sc = res.get("structuredContent")
            v = sc.get("result") if isinstance(sc, dict) and set(sc) == {"result"} else sc
            # "truncated" comes only from the tool result's structure (tools.py: trailing {"truncated": true}
            # item in a list, or a top-level "truncated" key). Never inferred from message text.
            if isinstance(v, list):
                cut = bool(v) and isinstance(v[-1], dict) and v[-1] == {"truncated": True}
                out["items"] = len(v) - cut
                if cut:
                    out["truncated"] = True
            elif isinstance(v, dict) and v.get("truncated") is True:
                out["truncated"] = True
        except (ValueError, AttributeError):
            pass
        return out

    @staticmethod
    def _peek(path, method, h, query, body) -> dict:
        """Best-effort audit fields. Never records content, queries, ids, secrets or tokens."""
        out: dict = {}
        try:
            auth = (h.get("authorization") or [""])[0]
            if path == "/mcp" and auth.lower().startswith("bearer "):
                out["token"] = hash_prefix(auth[7:].strip())
            if path == "/authorize":
                q = parse_qs(query.decode("latin-1"))
                out["client_id"] = (q.get("client_id") or [""])[0][:64]
                out["redirect_uri"] = (q.get("redirect_uri") or [""])[0][:200]
                out["has_resource"] = "resource" in q
            elif path in ("/token", "/revoke"):
                f = parse_qs(body.decode("latin-1"))
                cid = (f.get("client_id") or [""])[0]
                if auth.lower().startswith("basic "):
                    out["auth_method"] = "basic"
                    cid = unquote(base64.b64decode(auth[6:]).decode("latin-1").split(":", 1)[0])
                else:
                    out["auth_method"] = "post" if "client_secret" in f else "none"
                out["client_id"] = cid[:64]
                if path == "/token":
                    out["grant"] = (f.get("grant_type") or [""])[0][:32]
            elif path == "/mcp" and method == "POST" and body:
                msg = json.loads(body)
                if isinstance(msg, dict) and msg.get("method") == "tools/call":
                    p = msg.get("params") or {}
                    name = str(p.get("name", ""))
                    out["tool"] = name if re.fullmatch(r"[A-Za-z0-9_]{1,64}", name) else "?"
                    args = p.get("arguments") or {}
                    if isinstance(args, dict):
                        out["arg_keys"] = [k if re.fullmatch(r"[a-z_]{1,32}", k) else "?" for k in list(args)[:20]]
                        if isinstance(args.get("query"), str):
                            out["query_len"] = len(args["query"])
        except Exception:
            pass
        return out


def wrap(asgi_app, cfg: Config, clock=time.monotonic):
    """Wrap the SDK's Starlette app with the guard. Call once, outermost."""
    return Guard(asgi_app, cfg, clock)

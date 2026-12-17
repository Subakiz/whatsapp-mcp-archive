"""sqlite state (auth.db) and the OAuth authorization-server provider.

Secrets (codes, access/refresh tokens, pending ids, CSRF secrets) are 256-bit random strings stored only as
sha256 hex. Single-use and rotation rules are enforced with conditional UPDATEs inside BEGIN IMMEDIATE.
Client secrets are stored as issued: the SDK compares them in plaintext (see PLAN section 1).
"""
import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Callable
from urllib.parse import urlencode

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl

from .config import CHATGPT_REDIRECT_URI, CLAUDE_REDIRECT_URI, Config
from .guard import audit  # single audit path: adds ts, keeps only whitelisted keys, redacts token-shaped strings

SCOPE = "whatsapp.archive.read"
DAY = 86400
_AUTH_METHODS = {"none", "client_secret_post", "client_secret_basic"}
_GRANTS = {"authorization_code", "refresh_token"}

PROVIDER_REDIRECT_URIS: dict[str, str] = {
    "claude": CLAUDE_REDIRECT_URI,
    "chatgpt": CHATGPT_REDIRECT_URI,
}
PROVIDER_DEFAULT_NAMES: dict[str, str] = {
    "claude": "claude.ai",
    "chatgpt": "chatgpt.com",
}

MAX_PENDING = 20  # live consent requests kept at once; the oldest are dropped first


class ClientLimitError(ValueError):
    """Raised when registering or creating a client would exceed cfg.max_clients."""


def h(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def _valid_scopes(raw: str | list[str]) -> bool:
    items = raw.split() if isinstance(raw, str) else list(raw)
    return bool(items) and set(items) == {SCOPE}


_SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS clients(client_id TEXT PRIMARY KEY, info_json TEXT NOT NULL, source TEXT NOT NULL,
  created_at INT NOT NULL, consented_at INT);
CREATE TABLE IF NOT EXISTS pending(id_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, params_json TEXT NOT NULL,
  csrf_hash TEXT NOT NULL DEFAULT '', created_at INT NOT NULL, expires_at INT NOT NULL);
CREATE TABLE IF NOT EXISTS codes(code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, family_id TEXT NOT NULL,
  scopes TEXT NOT NULL, code_challenge TEXT NOT NULL, redirect_uri TEXT NOT NULL, redirect_explicit INT NOT NULL,
  resource TEXT, expires_at INT NOT NULL, used_at INT, claim TEXT, exchanged INT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS families(family_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, created_at INT NOT NULL,
  max_expires_at INT NOT NULL, revoked_at INT, revoke_reason TEXT);
CREATE TABLE IF NOT EXISTS tokens(token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, family_id TEXT NOT NULL,
  client_id TEXT NOT NULL, scopes TEXT NOT NULL, resource TEXT, expires_at INT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active', rotated_at INT, successor_hash TEXT, created_at INT NOT NULL);
CREATE INDEX IF NOT EXISTS tokens_family ON tokens(family_id);
CREATE TABLE IF NOT EXISTS totp_state(id INT PRIMARY KEY CHECK(id=1), last_step INT NOT NULL, consec_fails INT NOT NULL,
  locked_until INT NOT NULL, day INT NOT NULL, day_fails INT NOT NULL, hard_locked INT NOT NULL);
INSERT OR IGNORE INTO totp_state VALUES(1,0,0,0,0,0,0);
"""


class _Tx:
    """BEGIN IMMEDIATE ... COMMIT/ROLLBACK under the store lock. A class, not @contextmanager: contextlib sets
    __traceback__ on the re-raised exception, which fails for the SDK's frozen TokenError/AuthorizeError."""

    def __init__(self, store: "Store"):
        self.s = store

    def __enter__(self):
        self.s._lock.acquire()
        try:
            self.s._db.execute("BEGIN IMMEDIATE")
        except BaseException:
            self.s._lock.release()
            raise
        return self.s._db

    def __exit__(self, exc_type, exc, tb):
        db = self.s._db
        try:
            if exc_type:
                if db.in_transaction:
                    db.execute("ROLLBACK")
            else:
                try:
                    db.execute("COMMIT")
                except BaseException:
                    try:
                        if db.in_transaction:
                            db.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
        finally:
            self.s._lock.release()
        return False


class Store:
    """One sqlite connection behind a lock. clock is injectable for tests."""

    def __init__(self, path, clock: Callable[[], float] = time.time):
        path = Path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(path.parent, 0o700)
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
        os.chmod(path, 0o600)
        self.path = path
        self.clock = clock
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)

    def now(self) -> int:
        return int(self.clock())

    def tx(self) -> "_Tx":
        return _Tx(self)

    def one(self, sql, args=()):
        with self._lock:
            return self._db.execute(sql, args).fetchone()

    def run(self, sql, args=()) -> int:
        with self._lock:
            return self._db.execute(sql, args).rowcount

    def close(self) -> None:
        self._db.close()

    # settings / clients -------------------------------------------------------------------------
    def get_setting(self, key: str, default: str = "0") -> str:
        r = self.one("SELECT value FROM settings WHERE key=?", (key,))
        return r["value"] if r else default

    def set_setting(self, key: str, value: str) -> None:
        self.run("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def dcr_open(self) -> bool:
        return self.now() < int(self.get_setting("dcr_open_until"))

    def dcr_provider(self) -> str:
        return self.get_setting("dcr_provider", "")

    def open_dcr(self, minutes: int, provider: str = "claude") -> None:
        if provider not in PROVIDER_REDIRECT_URIS:
            raise ValueError(f"unknown provider: {provider!r}")
        until = str(self.now() + minutes * 60)
        with self.tx() as db:
            db.execute(
                "INSERT INTO settings(key,value) VALUES('dcr_open_until',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (until,),
            )
            db.execute(
                "INSERT INTO settings(key,value) VALUES('dcr_provider',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (provider,),
            )

    def client_count(self) -> int:
        return self.one("SELECT count(*) AS n FROM clients")["n"]

    def add_client(self, info: OAuthClientInformationFull, source: str, *, max_clients: int | None = None) -> None:
        """Atomically enforce max_clients (if given) and insert a client inside BEGIN IMMEDIATE."""
        now = self.now()
        payload = info.model_dump_json(exclude_none=True)
        with self.tx() as db:
            if max_clients is not None:
                n = db.execute("SELECT count(*) AS n FROM clients").fetchone()["n"]
                if n >= max_clients:
                    raise ClientLimitError("too many clients")
            db.execute(
                "INSERT INTO clients(client_id,info_json,source,created_at) VALUES(?,?,?,?)",
                (info.client_id, payload, source, now),
            )

    def prune(self, pending_ttl_s: int) -> None:
        now = self.now()
        with self.tx() as db:
            self._prune_in_tx(db, now, pending_ttl_s)

    @staticmethod
    def _prune_in_tx(db, now: int, pending_ttl_s: int) -> None:
        db.execute("DELETE FROM pending WHERE expires_at < ?", (now,))
        db.execute("DELETE FROM codes WHERE expires_at < ?", (now - DAY,))
        db.execute("DELETE FROM tokens WHERE expires_at < ?", (now - DAY,))
        db.execute("DELETE FROM families WHERE max_expires_at < ?", (now - DAY,))
        db.execute("DELETE FROM clients WHERE source='dcr' AND consented_at IS NULL AND created_at < ?",
                   (now - pending_ttl_s,))

    # revocation ---------------------------------------------------------------------------------
    @staticmethod
    def _revoke_family(db, family_id: str, reason: str, now: int) -> None:
        db.execute("UPDATE families SET revoked_at=?, revoke_reason=? WHERE family_id=? AND revoked_at IS NULL",
                   (now, reason, family_id))
        db.execute("UPDATE tokens SET status='revoked' WHERE family_id=? AND status!='revoked'", (family_id,))

    def revoke_family(self, family_id: str, reason: str) -> None:
        with self.tx() as db:
            self._revoke_family(db, family_id, reason, self.now())
        audit("family_revoked", family=family_id[:8], reason=reason)

    def revoke_all(self, purge_clients: bool = False) -> int:
        now = self.now()
        with self.tx() as db:
            fams = [r[0] for r in db.execute("SELECT family_id FROM families WHERE revoked_at IS NULL")]
            for f in fams:
                self._revoke_family(db, f, "revoke_all", now)
            db.execute("UPDATE tokens SET status='revoked' WHERE status!='revoked'")
            db.execute("DELETE FROM pending")
            db.execute("DELETE FROM codes")
            db.execute("INSERT INTO settings(key,value) VALUES('dcr_open_until','0') "
                       "ON CONFLICT(key) DO UPDATE SET value='0'")
            db.execute("INSERT INTO settings(key,value) VALUES('dcr_provider','') "
                       "ON CONFLICT(key) DO UPDATE SET value=''")
            if purge_clients:
                db.execute("DELETE FROM clients")
        audit("family_revoked", count=len(fams), reason="revoke_all")
        return len(fams)

    def active_token_count(self) -> int:
        return self.one("SELECT count(*) AS n FROM tokens WHERE status='active'")["n"]

    # totp lockout state -------------------------------------------------------------------------
    def totp_attempt(self, verify: Callable[[int], int | None], cfg: Config) -> str:
        """Atomic check of one TOTP attempt. verify(now) returns the matched step or None.
        Returns ok | bad | replay | locked | hard_locked. Locks are checked before verify runs."""
        now = self.now()
        with self.tx() as db:
            s = db.execute("SELECT * FROM totp_state WHERE id=1").fetchone()
            if s["hard_locked"]:
                return "hard_locked"
            if s["locked_until"] > now:
                return "locked"
            today = now // DAY
            day_fails = s["day_fails"] if s["day"] == today else 0
            step = verify(now)
            if step is not None and step > s["last_step"]:
                db.execute("UPDATE totp_state SET last_step=?, consec_fails=0, day=?, day_fails=? WHERE id=1",
                           (step, today, day_fails))
                return "ok"
            consec, day_fails, locked_until, hard = s["consec_fails"] + 1, day_fails + 1, 0, 0
            if day_fails >= cfg.daily_fail_cap:
                hard = 1
            elif consec >= cfg.lock_after_fails:
                locked_until, consec = now + cfg.lock_s, 0
            db.execute("UPDATE totp_state SET consec_fails=?, locked_until=?, day=?, day_fails=?, hard_locked=? WHERE id=1",
                       (consec, locked_until, today, day_fails, hard))
            return "replay" if step is not None else "bad"

    def totp_lock(self) -> str | None:
        s = self.one("SELECT locked_until, hard_locked FROM totp_state WHERE id=1")
        if s["hard_locked"]:
            return "hard_locked"
        return "locked" if s["locked_until"] > self.now() else None

    def unlock(self) -> None:
        self.run("UPDATE totp_state SET consec_fails=0, locked_until=0, day_fails=0, hard_locked=0 WHERE id=1")


# ---- provider models (extra fields never reach the client) -----------------------------------------
class WaCode(AuthorizationCode):
    claim: str
    family_id: str


class WaRefresh(RefreshToken):
    family_id: str
    grace: bool = False


class WaAccess(AccessToken):
    family_id: str


def _norm(url: str | None) -> str | None:
    return url.rstrip("/") if url else None


class Provider:
    """OAuthAuthorizationServerProvider backed by Store. Also holds consent-side pending/approve logic."""

    def __init__(self, store: Store, cfg: Config):
        self.s, self.cfg = store, cfg

    # clients ------------------------------------------------------------------------------------
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        r = self.s.one("SELECT info_json FROM clients WHERE client_id=?", (client_id,))
        return OAuthClientInformationFull.model_validate_json(r["info_json"]) if r else None

    async def register_client(self, info: OAuthClientInformationFull) -> None:
        cfg = self.cfg

        def deny(why: str, code="invalid_client_metadata"):
            audit("register_denied", reason=why)
            raise RegistrationError(code, why)

        uris = [str(u) for u in info.redirect_uris or []]
        if not uris or len(set(uris)) != 1 or any(u not in cfg.allowed_redirect_uris for u in uris):
            deny("redirect_uri not allowed", "invalid_redirect_uri")
        if not set(info.grant_types) <= _GRANTS:
            deny("grant_types not allowed")
        if info.response_types != ["code"]:
            deny("response_types not allowed")
        if info.token_endpoint_auth_method not in _AUTH_METHODS:
            deny("token_endpoint_auth_method not allowed")
        if info.scope is not None and not _valid_scopes(info.scope):
            deny("scope not allowed")
        info.scope = SCOPE

        name = info.client_name
        info.client_name = name if name and len(name) <= 64 and name.isprintable() else "unnamed client"
        for f in ("logo_uri", "client_uri", "tos_uri", "policy_uri", "jwks_uri", "jwks", "contacts"):
            setattr(info, f, None)

        now = self.s.now()
        payload = info.model_dump_json(exclude_none=True)
        denial: tuple[str, str] | None = None
        with self.s.tx() as db:
            self.s._prune_in_tx(db, now, cfg.pending_ttl_s)
            r_until = db.execute("SELECT value FROM settings WHERE key='dcr_open_until'").fetchone()
            until = int(r_until["value"]) if r_until else 0
            if now >= until:
                denial = ("registration is closed", "invalid_client_metadata")
            else:
                r_prov = db.execute("SELECT value FROM settings WHERE key='dcr_provider'").fetchone()
                prov = (r_prov["value"] if r_prov else "") or ""
                if prov:
                    expected_uri = PROVIDER_REDIRECT_URIS.get(prov)
                    if not expected_uri or uris != [expected_uri]:
                        denial = ("redirect_uri not allowed for active DCR provider", "invalid_redirect_uri")
                if denial is None:
                    n = db.execute("SELECT count(*) AS n FROM clients").fetchone()["n"]
                    if n >= cfg.max_clients:
                        denial = ("too many clients", "invalid_client_metadata")
                if denial is None:
                    db.execute(
                        "INSERT INTO clients(client_id,info_json,source,created_at) VALUES(?,?,?,?)",
                        (info.client_id, payload, "dcr", now),
                    )
        if denial is not None:
            deny(denial[0], denial[1])
        audit("register_ok", client=info.client_id)

    # authorize ----------------------------------------------------------------------------------
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        cfg, now = self.cfg, self.s.now()
        want = _norm(cfg.resource_url)
        if params.resource is None:
            if cfg.require_resource:
                raise AuthorizeError("invalid_target", "resource parameter required")
        elif _norm(params.resource) != want:
            raise AuthorizeError("invalid_target", "unknown resource")
        row = self.s.one("SELECT source, created_at, consented_at FROM clients WHERE client_id=?", (client.client_id,))
        if row is None:
            raise AuthorizeError("access_denied", "unknown client")
        if row["source"] == "dcr" and row["consented_at"] is None and row["created_at"] + cfg.pending_ttl_s < now:
            audit("consent_refused_stale_client", client=client.client_id)
            raise AuthorizeError("access_denied", "registration is stale")
        if client.scope is not None and not _valid_scopes(client.scope):
            raise AuthorizeError("invalid_scope", "client scope not allowed")
        scopes = params.scopes or [SCOPE]
        if not _valid_scopes(scopes):
            raise AuthorizeError("invalid_scope", "unknown scope")
        req, p = secrets.token_urlsafe(32), {
            "state": params.state, "scopes": scopes, "code_challenge": params.code_challenge,
            "redirect_uri": str(params.redirect_uri), "redirect_explicit": params.redirect_uri_provided_explicitly,
            "resource": cfg.resource_url,
        }
        with self.s.tx() as db:  # bound the table: drop expired rows, then the oldest beyond the cap
            db.execute("DELETE FROM pending WHERE expires_at < ?", (now,))
            db.execute("DELETE FROM pending WHERE id_hash IN (SELECT id_hash FROM pending "
                       "ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?)", (MAX_PENDING - 1,))
            db.execute("INSERT INTO pending(id_hash,client_id,params_json,created_at,expires_at) VALUES(?,?,?,?,?)",
                       (h(req), client.client_id, json.dumps(p), now, now + cfg.pending_ttl_s))
        audit("authorize_pending", client=client.client_id)
        return f"{cfg.issuer_url}/consent?{urlencode({'req': req})}"

    # consent side -------------------------------------------------------------------------------
    def pending(self, req: str) -> dict | None:
        """Live pending request joined with its client, or None."""
        r = self.s.one(
            "SELECT p.client_id, p.params_json, p.created_at AS pcreated, c.info_json, c.source, c.created_at AS ccreated "
            "FROM pending p JOIN clients c USING(client_id) WHERE p.id_hash=? AND p.expires_at>=?", (h(req), self.s.now()))
        if r is None:
            return None
        info = json.loads(r["info_json"])
        return {"client_id": r["client_id"], "params": json.loads(r["params_json"]), "pending_at": r["pcreated"],
                "client_name": info.get("client_name") or "unnamed client", "source": r["source"],
                "client_at": r["ccreated"]}

    def issue_csrf(self, req: str) -> str:
        csrf = secrets.token_urlsafe(32)
        self.s.run("UPDATE pending SET csrf_hash=? WHERE id_hash=?", (h(csrf), h(req)))
        return csrf

    def check_csrf(self, req: str, csrf: str) -> bool:
        r = self.s.one("SELECT csrf_hash FROM pending WHERE id_hash=?", (h(req),))
        return bool(r and r["csrf_hash"]) and secrets.compare_digest(r["csrf_hash"], h(csrf))

    def deny(self, req: str) -> bool:
        return self.s.run("DELETE FROM pending WHERE id_hash=?", (h(req),)) == 1

    def approve(self, req: str) -> tuple[str, dict] | None:
        """Atomically consume the pending request, record consent and mint a code. Returns (code, params)."""
        cfg, now = self.cfg, self.s.now()
        code = secrets.token_urlsafe(32)
        with self.s.tx() as db:
            r = db.execute("SELECT client_id, params_json FROM pending WHERE id_hash=? AND expires_at>=?",
                           (h(req), now)).fetchone()
            if r is None or db.execute("DELETE FROM pending WHERE id_hash=?", (h(req),)).rowcount != 1:
                return None
            c = db.execute("SELECT source FROM clients WHERE client_id=?", (r["client_id"],)).fetchone()
            if c is None:
                return None
            p = json.loads(r["params_json"])
            if not _valid_scopes(p.get("scopes") or []):
                return None
            db.execute("UPDATE clients SET consented_at=? WHERE client_id=? AND consented_at IS NULL", (now, r["client_id"]))
            closed = c["source"] == "dcr"
            if closed:
                db.execute("INSERT INTO settings(key,value) VALUES('dcr_open_until','0') "
                           "ON CONFLICT(key) DO UPDATE SET value='0'")
                db.execute("INSERT INTO settings(key,value) VALUES('dcr_provider','') "
                           "ON CONFLICT(key) DO UPDATE SET value=''")
            fam = str(uuid.uuid4())
            db.execute("INSERT INTO families(family_id,client_id,created_at,max_expires_at) VALUES(?,?,?,?)",
                       (fam, r["client_id"], now, now + cfg.family_max_ttl_s))
            db.execute("INSERT INTO codes(code_hash,client_id,family_id,scopes,code_challenge,redirect_uri,"
                       "redirect_explicit,resource,expires_at) VALUES(?,?,?,?,?,?,?,?,?)",
                       (h(code), r["client_id"], fam, " ".join(p["scopes"]), p["code_challenge"], p["redirect_uri"],
                        int(p["redirect_explicit"]), p["resource"], now + cfg.code_ttl_s))
        if closed:
            audit("dcr_closed", reason="first_consent")
        audit("consent_ok", client=r["client_id"], family=fam[:8])
        audit("code_issued", client=r["client_id"], family=fam[:8])
        return code, p

    # code exchange ------------------------------------------------------------------------------
    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> WaCode | None:
        ch, now, claim = h(authorization_code), self.s.now(), secrets.token_urlsafe(16)
        replay = False
        with self.s.tx() as db:
            row = db.execute("SELECT * FROM codes WHERE code_hash=?", (ch,)).fetchone()
            if row is None or row["client_id"] != client.client_id:
                return None
            if db.execute("UPDATE codes SET used_at=?, claim=? WHERE code_hash=? AND used_at IS NULL",
                          (now, claim, ch)).rowcount == 0:
                self.s._revoke_family(db, row["family_id"], "code_replay", now)
                replay = True
        if replay:
            audit("code_replay", client=client.client_id, family=row["family_id"][:8])
            return None
        if row["expires_at"] < now:
            return None
        if not _valid_scopes(row["scopes"]) or _norm(row["resource"]) != _norm(self.cfg.resource_url):
            return None
        return WaCode(
            code=authorization_code, scopes=row["scopes"].split(), expires_at=row["expires_at"],
            client_id=row["client_id"], code_challenge=row["code_challenge"], redirect_uri=AnyUrl(row["redirect_uri"]),
            redirect_uri_provided_explicitly=bool(row["redirect_explicit"]), resource=row["resource"],
            claim=claim, family_id=row["family_id"])

    def _issue_pair(self, db, fam, client_id: str, scopes: str, resource: str | None, now: int) -> tuple[OAuthToken, str]:
        cfg = self.cfg
        access, refresh = "wat_" + secrets.token_urlsafe(32), "wrt_" + secrets.token_urlsafe(32)
        a_exp = min(now + cfg.access_ttl_s, fam["max_expires_at"])
        r_exp = min(now + cfg.refresh_idle_ttl_s, fam["max_expires_at"])
        for tok, kind, exp in ((access, "access", a_exp), (refresh, "refresh", r_exp)):
            db.execute("INSERT INTO tokens(token_hash,kind,family_id,client_id,scopes,resource,expires_at,created_at) "
                       "VALUES(?,?,?,?,?,?,?,?)", (h(tok), kind, fam["family_id"], client_id, scopes, resource, exp, now))
        return OAuthToken(access_token=access, expires_in=a_exp - now, scope=scopes, refresh_token=refresh), h(refresh)

    @staticmethod
    def _live_family(db, family_id: str, now: int):
        fam = db.execute("SELECT * FROM families WHERE family_id=?", (family_id,)).fetchone()
        if fam is None or fam["revoked_at"] is not None or now >= fam["max_expires_at"]:
            raise TokenError("invalid_grant", "grant is no longer valid")
        return fam

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code: WaCode) -> OAuthToken:
        if not _valid_scopes(authorization_code.scopes):
            raise TokenError("invalid_scope", "unknown scope")
        if _norm(authorization_code.resource) != _norm(self.cfg.resource_url):
            raise TokenError("invalid_target", "unknown resource")
        now = self.s.now()
        with self.s.tx() as db:
            if db.execute("UPDATE codes SET exchanged=1 WHERE code_hash=? AND claim=? AND exchanged=0",
                          (h(authorization_code.code), authorization_code.claim)).rowcount == 0:
                raise TokenError("invalid_grant", "authorization code is not valid")
            fam = self._live_family(db, authorization_code.family_id, now)
            tok, _ = self._issue_pair(db, fam, client.client_id, " ".join(authorization_code.scopes),
                                      authorization_code.resource, now)
        audit("token_issued", client=client.client_id, family=authorization_code.family_id[:8])
        return tok

    # refresh ------------------------------------------------------------------------------------
    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> WaRefresh | None:
        th, now, reuse, grace = h(refresh_token), self.s.now(), None, False
        with self.s.tx() as db:
            row = db.execute("SELECT t.*, f.revoked_at, f.max_expires_at FROM tokens t JOIN families f USING(family_id) "
                             "WHERE t.token_hash=? AND t.kind='refresh'", (th,)).fetchone()
            if row is None or row["client_id"] != client.client_id:
                return None
            if (row["revoked_at"] is not None or now >= row["max_expires_at"] or row["expires_at"] < now
                    or not _valid_scopes(row["scopes"]) or _norm(row["resource"]) != _norm(self.cfg.resource_url)):
                return None
            if row["status"] == "rotated" and row["rotated_at"] is not None and now - row["rotated_at"] <= self.cfg.refresh_grace_s:
                succ = db.execute("SELECT status FROM tokens WHERE token_hash=? AND kind='refresh'",
                                  (row["successor_hash"],)).fetchone()
                grace = succ is not None and succ["status"] == "active"
            if row["status"] != "active" and not grace:
                self.s._revoke_family(db, row["family_id"], "refresh_reuse", now)
                reuse = row["family_id"]
        if reuse:
            audit("refresh_reuse", client=client.client_id, family=reuse[:8])
            return None
        return WaRefresh(token=refresh_token, client_id=row["client_id"], scopes=row["scopes"].split(),
                         expires_at=row["expires_at"], resource=row["resource"], family_id=row["family_id"], grace=grace)

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token: WaRefresh,
                                     scopes: list[str]) -> OAuthToken:
        if not _valid_scopes(scopes):
            raise TokenError("invalid_scope", "unknown scope")
        now, th = self.s.now(), h(refresh_token.token)
        bad = TokenError("invalid_grant", "refresh token is not valid")
        with self.s.tx() as db:
            row = db.execute("SELECT * FROM tokens WHERE token_hash=? AND kind='refresh' AND client_id=?",
                             (th, client.client_id)).fetchone()
            if row is None or not _valid_scopes(row["scopes"]) or _norm(row["resource"]) != _norm(self.cfg.resource_url):
                raise bad
            fam = self._live_family(db, row["family_id"], now)
            if refresh_token.grace:
                if row["status"] != "rotated" or now - (row["rotated_at"] or 0) > self.cfg.refresh_grace_s:
                    raise bad
                if db.execute("UPDATE tokens SET status='revoked' WHERE token_hash=? AND kind='refresh' AND status='active'",
                              (row["successor_hash"],)).rowcount == 0:
                    raise bad
            elif row["status"] != "active":
                raise bad
            db.execute("UPDATE tokens SET status='revoked' WHERE family_id=? AND kind='access' AND status='active'",
                       (row["family_id"],))
            tok, new_hash = self._issue_pair(db, fam, client.client_id, " ".join(scopes), row["resource"], now)
            if refresh_token.grace:
                db.execute("UPDATE tokens SET successor_hash=? WHERE token_hash=?", (new_hash, th))
            elif db.execute("UPDATE tokens SET status='rotated', rotated_at=?, successor_hash=? "
                            "WHERE token_hash=? AND status='active'", (now, new_hash, th)).rowcount == 0:
                raise bad
        audit("refresh_grace" if refresh_token.grace else "refresh_rotated", client=client.client_id,
              family=row["family_id"][:8])
        return tok

    # bearer / revoke ----------------------------------------------------------------------------
    async def load_access_token(self, token: str) -> WaAccess | None:
        now = self.s.now()
        r = self.s.one(
            "SELECT t.*, f.revoked_at, f.max_expires_at, (SELECT 1 FROM clients c WHERE c.client_id=t.client_id) AS cl "
            "FROM tokens t JOIN families f USING(family_id) WHERE t.token_hash=? AND t.kind='access'", (h(token),))
        if (r is None or r["status"] != "active" or r["expires_at"] <= now or r["revoked_at"] is not None
                or now >= r["max_expires_at"] or not r["cl"]
                or not _valid_scopes(r["scopes"])
                or _norm(r["resource"]) != _norm(self.cfg.resource_url)):
            return None
        return WaAccess(token=token, client_id=r["client_id"], scopes=r["scopes"].split(), expires_at=r["expires_at"],
                        resource=self.cfg.resource_url, family_id=r["family_id"])

    async def revoke_token(self, token: WaAccess | WaRefresh) -> None:
        self.s.revoke_family(token.family_id, "revoked_by_client")

# WhatsApp Remote MCP: build plan (revision 3 — CP3B Remote Archive & ChatGPT Web)

Status: CP1–CP4 + CP3B implemented. Turning Tailscale Funnel on or changing live state requires explicit user approval.

## 0. Goal and non-goals

Goal: a single-user, strictly read-only MCP server that **claude.ai** and **ChatGPT Web (`chatgpt.com`)** custom connectors can reach over the internet through Tailscale Funnel, terminating at a process bound to `127.0.0.1`. It exposes the 11 read-only archive tools (`archive_reader.py` + bounded remote `media.py` / `extract.py`) with fail-closed blocklist enforcement, `ip_mode = "enforce"` (Anthropic + OpenAI connector IPv4 ranges), RFC 9207 issuer identification, and fresh `whatsapp.archive.read` OAuth consent.

Priorities: security first, then simplicity (one process hosting both the OAuth authorization server and the MCP resource server; stdlib plus `mcp`, `pillow`, `pypdf`, `defusedxml`).

Non-goals: write tools (zero send/edit/delete/mark-read), multi-user, exposing local filesystem paths or media keys, Claude Code or scheduled `routine/` over Funnel (`routine/` stays pinned to the 8-tool restricted stdio `main.py`).

Hard constraints:
- Import `archive_reader.py`, `media_client.py`, and `whatsapp.py` read-only via `sys.path` from `<REPO_ROOT>/whatsapp-mcp-server/`. `open_archive()` opens `messages.db` with `mode=ro`, `PRAGMA query_only=ON`, fail-closed blocklist checks across chats/senders/names/verified aliases, and explicit column allowlists. Never run raw SQL against `messages.db` from `wa_remote/`.
- Project at `<REPO_ROOT>/remote/` with its own `pyproject.toml`, `uv.lock`, and `.venv` managed via `uv`. Python 3.11.
- SDK pin: `mcp>=2.3.0,<3`, plus `pillow`, `pypdf`, `defusedxml`. `_OAuthCompatMiddleware` adds RFC 9207 `iss` + exact issuer equality, `client_secret_basic` without duplicate body `client_id`, and explicit `/token` `resource` validation.

## 1. SDK facts relied on (verified read-only in the 2.3.0 source clone)

- mcp.server.mcpserver.MCPServer(name, auth_server_provider=..., auth=AuthSettings(...)); with a provider the SDK verifies bearer tokens through provider.load_access_token.
- MCPServer.streamable_http_app(streamable_http_path="/mcp", json_response, stateless_http, max_request_body_size, transport_security, host) mounts: /.well-known/oauth-authorization-server, /authorize (GET, POST), /token, /register (if client_registration_options.enabled), /revoke (if revocation_options.enabled), and the RFC 9728 document at /.well-known/oauth-protected-resource/mcp (derived from resource_server_url). /mcp is wrapped in RequireAuthMiddleware: 401 with WWW-Authenticate Bearer ... resource_metadata="<url>".
- AuthSettings(issuer_url, resource_server_url, client_registration_options=ClientRegistrationOptions(enabled, valid_scopes, default_scopes), revocation_options=RevocationOptions(enabled), required_scopes, validate_token_resource). validate_token_resource=True makes BearerAuthBackend reject tokens whose AccessToken.resource is not resource_server_url; it also rejects past expires_at.
- Provider protocol: get_client, register_client (raise RegistrationError), authorize(client, AuthorizationParams) -> redirect URL (raise AuthorizeError, codes include invalid_target, access_denied), load_authorization_code, exchange_authorization_code, load_refresh_token, exchange_refresh_token(client, rt, scopes), load_access_token, revoke_token. Provider model subclasses may carry extra fields.
- /token order for authorization_code (token.py): load_authorization_code -> client_id match -> expiry -> redirect_uri match (mismatch = invalid_request) -> PKCE S256 (mismatch = invalid_grant) -> exchange_authorization_code. Refresh: load_refresh_token -> client_id match -> expiry -> scope subset -> exchange_refresh_token. Responses carry Cache-Control: no-store.
- /authorize: SDK validates client_id exists, redirect_uri in the client's registered list (no redirect on failure), scope; passes resource through to the provider without checking it.
- The SDK does NOT make codes single-use, rotate refresh tokens, detect reuse, check resource, render consent UI, or constrain DCR beyond grant/response types and scopes. The provider does all of that (section 5).
- ClientAuthenticator compares client.client_secret from get_client in plaintext (hmac.compare_digest) and accepts only the client's registered token_endpoint_auth_method. So client secrets are stored as issued (sqlite 0600 in a 0700 dir). A client secret alone grants nothing without a TOTP-approved code or a live refresh token. Codes and tokens are stored hashed.
- MCPServer.custom_route(path, methods) adds unauthenticated routes (used for /consent). MCPServer.tool(name, title, description, annotations, structured_output) exists.
- TransportSecuritySettings(enable_dns_rebinding_protection, allowed_hosts, allowed_origins) guards /mcp only and requires Content-Type application/json on POST; our guard applies Host/Origin to every path.

## 2. Files and ownership (10 modules)

All paths under `<REPO_ROOT>/remote/`. Package `wa_remote` (avoids clashing with `whatsapp.py` and `main.py` on `sys.path`).

| File | Owner | Purpose |
|---|---|---|
| `pyproject.toml`, `uv.lock` | CP1 / CP3B | `mcp>=2.3.0,<3`, `pillow`, `pypdf`, `defusedxml`; dev: `pytest`, `httpx` |
| `wa_remote/__init__.py` | CP1 | empty |
| `wa_remote/config.py` | CP1 / CP3B | `config.toml` + `WA_*` env overrides into a frozen dataclass; media budgets, `openai_ip_file`, dual redirect URIs & origins |
| `wa_remote/ip_ranges.py` | CP3B | static Anthropic + validated OpenAI connector IPv4 loader and atomic HTTPS refresher (`refresh-openai-ips`) |
| `wa_remote/extract.py` | CP3B | isolated subprocess document extractor (`python -I -B`) for text/CSV/MD/JSON, PDF, and hardened DOCX (`defusedxml`, bomb/macro/external-rel checks) |
| `wa_remote/media.py` | CP3B | remote `get_media` policy, Pillow EXIF-stripped raster re-encoding, magic-byte MIME verification, wire-size enforcement, `MEDIA_AUDIT_CTX` |
| `wa_remote/tools.py` | CP1 / CP3B | read-only import of `archive_reader.py` / `media_client.py` / `whatsapp.py`; 11 read-only tools with arg/byte caps; expanded `scope_selfcheck()` |
| `wa_remote/app.py` | CP1–CP3B | `MCPServer` + `AuthSettings` + `/consent` + `_OAuthCompatMiddleware` (RFC 9207 `iss`, exact issuer equality, `client_secret_basic`, `/token` `resource`) + `guard.wrap` |
| `wa_remote/store.py` | CP2 / CP3B | sqlite schema, `whatsapp.archive.read` scope enforcement, atomic `max_clients`, provider-scoped DCR, single-use codes, refresh rotation/grace |
| `wa_remote/consent.py` | CP2 / CP3B | `/consent` GET/POST, RFC 6238 TOTP, verified provider display, expanded access disclosure, per-request CSP `form-action`, RFC 9207 `iss` |
| `wa_remote/admin.py` | CP2 / CP3B | CLI: `init-totp`, `add-client --provider claude|chatgpt`, `open-dcr --provider`, `refresh-openai-ips`, `revoke-all`, `remove-client`, `unlock`, `prune` |
| `wa_remote/guard.py` | CP3 / CP3B | outermost ASGI middleware (kill file, route/method allowlist, Host, Origin, combined IPv4 allowlist, rate limits, body caps, `CAPTURE_MAX=100_000` single-chunk overflow fix, `get_media` capture bypass + `ContextVar` stats, `Cache-Control: no-store` on `/mcp`) |
| `scripts/killswitch.sh` | CP3 | Funnel off, kill file, stop service, revoke all |
| `deploy/com.local.whatsapp-mcp-remote.plist` | CP3 | LaunchAgent template |
| `config.example.toml` | CP1 / CP3B | documented defaults (no secrets) |
| `tests/*` | CP1–CP3B | unit, OAuth, guard, E2E, `test_archive_isolation.py`, `test_remote_media.py`, `test_chatgpt_oauth.py`, `test_ip_ranges.py` |
| `RUNBOOK.md` | CP5 / CP3B | go-live, scope migration, ChatGPT & Claude hosted smoke tests (AC-30), and rollback |

Parallelism: after CP1, CP2 (store, consent, admin) and CP3 (guard, killswitch, plist) own disjoint files; app.py edits are serialized (CP3 only adds the guard wrapper and logging lines). Separate scratch and state dirs per builder.

Inspection without extra admin commands: sqlite3 "$STATE/auth.db" 'select client_id, source, created_at, consented_at from clients;' and similar queries are documented in RUNBOOK.md instead of list/del/status subcommands.

## 3. Runtime layout and config

- Bind 127.0.0.1:8765 only; app.py refuses any other host. uvicorn.run(app, host="127.0.0.1", port, proxy_headers=False, server_header=False, date_header=False, access_log=False, limit_concurrency=32, timeout_keep_alive=5). proxy_headers=False: client-IP parsing lives in guard.py, explicit and tested.
- Logging: logging.getLogger("mcp") and "uvicorn" at WARNING (no request bodies or tool arguments in server.log). whatsapp.py prints DB errors to stdout; stdout/stderr go to server.log.
- State dir ~/Library/Application Support/whatsapp-mcp-remote/ (0700): auth.db, audit.log (rotated 10 MB x 5), server.log, all 0600 (chmod at startup and Umask 077 in the plist); DISABLED = kill file.
- Config: <REPO_ROOT>/remote/config.toml (path via WA_REMOTE_CONFIG; keys overridable by WA_<KEY>). No secrets. Keys and defaults:
  - public_host (required, "<machine>.<tailnet>.ts.net"); derived issuer_url = https://<public_host>, resource_url = https://<public_host>/mcp
  - port = 8765
  - allowed_hosts = [public_host, public_host + ":443"] (one list used by both guard and TransportSecuritySettings)
  - allowed_origins = ["https://<public_host>", "https://claude.ai"]
  - allowed_redirect_uris = ["https://claude.ai/api/mcp/auth_callback"] (list; see runbook for the claude.com fallback)
  - max_clients = 3
  - ip_allowlist = ["160.79.104.0/21", "153.61.208.0/20"]; ip_mode = "enforce" | "off" ("off" logs a warning on every start and every 100 requests)
  - client_ip_header = "x-forwarded-for"
  - access_ttl_s = 900; refresh_idle_ttl_s = 604800; family_max_ttl_s = 2592000; code_ttl_s = 60; pending_ttl_s = 600; refresh_grace_s = 30
  - require_resource = true
  - totp_keychain_service = "whatsapp-mcp-remote-totp"; lock_after_fails = 5; lock_s = 900; daily_fail_cap = 10
  - body_max_oauth = 16384; body_max_mcp = 65536; result_max_bytes = 100000; content_max_chars = 2000
  - rate_per_ip_per_min = 120; register_per_hour = 5; consent_post_per_ip_per_min = 10
  - log_forwarding_headers = false (CP5 verification only)
- Startup checks (failure = non-zero exit; DISABLED present = exit 0 so launchd does not respawn): bind is 127.0.0.1; issuer https; state dir/file permissions fixed or refuse; TOTP secret readable from Keychain; whatsapp.py imports and a test _connect() shows temp views chats and messages in sqlite_temp_master; CIDRs parse when ip_mode=enforce. Then prune expired rows (section 4).

## 4. Data model (sqlite, stdlib sqlite3)

Why sqlite: refresh tokens and lockout state must survive restarts; single-use codes, rotation and reuse detection need atomic conditional updates (UPDATE ... WHERE ..., check rowcount). A JSON file cannot do this safely; in-memory state would drop sessions and lockout counters on restart. One connection behind a threading.Lock; statements are tiny.

Secrets: codes, access tokens, refresh tokens, pending ids and per-pending CSRF secrets are secrets.token_urlsafe(32) (256 bits), stored only as sha256 hex (fast hash is fine for high-entropy input). Prefixes wat_ (access) and wrt_ (refresh) make leaks greppable.

Tables:
- settings(key TEXT PK, value TEXT): dcr_open_until (epoch, 0 = closed).
- clients(client_id TEXT PK, info_json TEXT, source TEXT 'static'|'dcr', created_at INT, consented_at INT NULL)
- pending(id_hash TEXT PK, client_id TEXT, params_json TEXT, csrf_hash TEXT, created_at INT, expires_at INT)
- codes(code_hash TEXT PK, client_id TEXT, family_id TEXT, scopes TEXT, code_challenge TEXT, redirect_uri TEXT, redirect_explicit INT, resource TEXT, expires_at INT, used_at INT NULL, claim TEXT NULL, exchanged INT DEFAULT 0)
- families(family_id TEXT PK, client_id TEXT, created_at INT, max_expires_at INT, revoked_at INT NULL, revoke_reason TEXT NULL)
- tokens(token_hash TEXT PK, kind TEXT 'access'|'refresh', family_id TEXT, client_id TEXT, scopes TEXT, resource TEXT, expires_at INT, status TEXT 'active'|'rotated'|'revoked', rotated_at INT NULL, successor_hash TEXT NULL, created_at INT)
- totp_state(id INT PK CHECK(id=1), last_step INT, consec_fails INT, locked_until INT, day INT, day_fails INT, hard_locked INT)

Prune (startup, each /register call, and admin prune): expired pending; codes older than 1 day; tokens expired over 1 day ago; DCR clients with consented_at NULL and created_at older than pending_ttl_s.

## 5. OAuth design

Scope: one scope `"whatsapp.archive.read"` (`valid_scopes = default_scopes = required_scopes`). Legacy `"whatsapp.read"` grants, tokens, and clients are rejected everywhere; upgrading requires revoking legacy grants and completing fresh TOTP consent.

### 5.1 Clients: per-provider static confidential clients are the primary path

- `admin.py add-client --provider claude|chatgpt [--name ...] [--auth-method client_secret_post|client_secret_basic]` creates a `'static'` confidential client bound strictly to that provider's single exact callback URI (`https://claude.ai/api/mcp/auth_callback` or `https://chatgpt.com/connector_platform_oauth_redirect`). Cross-provider redirects fail closed with 400 (no redirect). `max_clients` (default 3) is enforced atomically (`BEGIN IMMEDIATE`) across both static and dynamic registrations.
- `_OAuthCompatMiddleware` implements RFC 9207 issuer identification (`authorization_response_iss_parameter_supported: true`, exact `issuer` equality across `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource/mcp`, and `iss` query param on every authorization redirect), `client_secret_basic` without duplicate `client_id` in POST form bodies (working around the SDK's `client_auth.py` and `revoke.py` quirks), and explicit `/token` `resource` validation (rejecting duplicate/mismatched `resource` on both `authorization_code` and `refresh_token`, requiring `resource` on `authorization_code` when `require_resource = true`, and allowing `refresh_token` omitting `resource` to inherit its bound resource).
- DCR is closed by default. Temporary fallback: `admin.py open-dcr --provider claude|chatgpt --minutes N` (max 30), restricted strictly to that provider's single redirect URI, auto-closing on expiry or first consent.
- IP enforcement stays `ip_mode = "enforce"` with static Anthropic CIDRs plus `openai_ip_file = "openai-connectors.json"` refreshed via `admin.py refresh-openai-ips` (HTTPS-only, strict IPv4 CIDR validation, atomic `0600` install, last-known-good preservation).

### 5.2 Authorization request

- SDK validates client, redirect_uri, scope, then calls provider.authorize.
- provider.authorize: resource must be present and equal resource_url (trailing slash normalized), else AuthorizeError("invalid_target"). If require_resource=false (only after observing Claude omit it), a missing resource is bound to resource_url; a wrong resource is always refused.
- Refuses (AuthorizeError access_denied) a DCR client with consented_at NULL whose created_at is older than pending_ttl_s (stale registrations cannot be used to phish later).
- Creates a pending row (random id, params, CSRF secret, expires in pending_ttl_s) and returns https://<host>/consent?req=<id>; the SDK sends the 302.

### 5.3 Consent page (consent.py)

- GET /consent?req=: pending missing or expired -> plain 400 page, no redirect. TOTP locked -> page says locked, no form. Otherwise render a minimal HTML form, no JavaScript:
  - client name (HTML-escaped), client type (static or DCR), client registration age ("registered 3 days ago"), pending-request age ("request started 40 s ago"), redirect host, scope text "read WhatsApp group chats and released chats, read-only";
  - the warning "Approve only if you clicked Connect in Claude in the last 2 minutes. If you did not, press Deny.";
  - hidden req and csrf (the per-pending CSRF secret) fields, a 6-digit TOTP input, Approve and Deny buttons.
  - Headers: Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://claude.ai; frame-ancestors 'none'; base-uri 'none'" (form-action must list the redirect target, because browsers apply it to the post-submit redirect), X-Frame-Options DENY, Referrer-Policy no-referrer, Cache-Control no-store.
- POST /consent: require Origin == https://<public_host>, or if Origin is absent Sec-Fetch-Site == same-origin; otherwise 403. Pending must exist and be unexpired; form csrf must match pending.csrf_hash (constant-time). No cookie (dropped for simplicity; Origin/Sec-Fetch-Site plus the per-pending secret cover CSRF).
  - Deny: delete pending, 303 to redirect_uri with error=access_denied and the original state.
  - Approve: TOTP check. Success: delete pending, set clients.consented_at, close the DCR window if the client is DCR, create family + code (code_ttl_s), audit consent_ok, 303 to construct_redirect_uri(redirect_uri, code, state). Failure: re-render with a generic "invalid code" message.
- TOTP: RFC 6238, HMAC-SHA1, 6 digits, 30 s step, steps now-1..now+1, stdlib hmac/hashlib/base64/struct, hmac.compare_digest. Input must be exactly 6 ASCII digits. No replay: reject if the matched step <= totp_state.last_step; on success store last_step and reset consec_fails.
- Lockout (global, single user, persisted, checked before computing TOTP): 5 consecutive failures -> locked for a fixed 15 minutes; 10 failures in a calendar day -> hard lock until admin.py unlock. Worst case 10 guesses/day x 3e-6 = 3e-5/day (about 1%/year), every failure audited. Trade-off: anyone who can create a pending request can lock the owner out (DoS). With DCR closed that needs the static client_id, which is not secret (it appears in authorize URLs) and /authorize is open to any browser, so the DoS stays possible. Accepted: lockout is recoverable locally, a guessed TOTP is not.
- Secret: 20 random bytes, base32. admin.py init-totp generates it, stores it by piping "add-generic-password -U -s whatsapp-mcp-remote-totp -a totp -w <secret>" into "security -i" on stdin (never in argv), prints the otpauth:// URI once, then asks for one code to verify. The server reads it once at startup with "security find-generic-password -s whatsapp-mcp-remote-totp -a totp -w" and keeps it in memory.

### 5.4 Code exchange (atomic claim in load)

- load_authorization_code(client, code): within one transaction:
  - row = lookup by hash; missing -> None.
  - row.client_id != client.client_id -> None (do not claim; the other client cannot burn it).
  - UPDATE codes SET used_at = now, claim = <fresh random> WHERE code_hash = ? AND used_at IS NULL. rowcount 0 -> replay: revoke the code's family and every token in it, audit code_replay, return None (SDK answers invalid_grant).
  - Return an AuthorizationCode subclass carrying the claim value.
- The SDK then checks expiry, redirect_uri, PKCE. Any failure leaves the code claimed (burned); a later retry is a replay. That is intended.
- exchange_authorization_code(client, code): UPDATE codes SET exchanged = 1 WHERE code_hash = ? AND claim = ? AND exchanged = 0; rowcount 0 -> TokenError invalid_grant. Only then issue access (access_ttl_s) and refresh (refresh_idle_ttl_s, capped by family max) in the code's family. Returns OAuthToken(expires_in=900, scope="whatsapp.read").
- The /token resource parameter is not visible to the provider; the token's resource is the one bound and checked at /authorize, so it cannot be widened. Documented limitation.

### 5.5 Refresh rotation, reuse detection, 30 s grace

- load_refresh_token: hash lookup; missing -> None; family revoked or past max -> None.
  - status active -> return it.
  - status rotated, now - rotated_at <= refresh_grace_s, and the successor refresh token is still active (never used) -> grace: return it marked as grace (handles Claude's backend retrying after a lost response).
  - otherwise (rotated outside grace, successor already used, or revoked) -> reuse detected: revoke the whole family, audit refresh_reuse, return None.
- exchange_refresh_token, one transaction:
  - normal: UPDATE tokens SET status='rotated', rotated_at=now, successor_hash=<new> WHERE hash=? AND status='active' (rowcount 0 -> invalid_grant); revoke other active access tokens of the family; insert new access + refresh.
  - grace: revoke the unused successor refresh and its access token, point successor_hash at a newly issued pair (rotated_at unchanged, so the grace window does not extend). If a thief and the owner both hold the old token, the loser's next refresh hits a revoked successor and the family is revoked, so detection still happens.
- Access tokens (load_access_token): kind access, status active, unexpired, family not revoked and within max, client still exists, resource == resource_url. Returns AccessToken(token, client_id, scopes, expires_at, resource=resource_url); validate_token_resource=True repeats the resource check.
- /revoke (enabled): SDK authenticates the client; provider.revoke_token revokes the token's whole family.

## 6. Tools (tools.py)

- sys.path.insert(0, "<REPO_ROOT>/whatsapp-mcp-server"), import whatsapp. Only the 8 public functions are called, with main.py's names, parameters and docstrings (plus "max 50" notes). ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False).
- Calls run in a worker thread (anyio.to_thread.run_sync) with a 10 s timeout.
- Real return types (checked in whatsapp.py), and how each is shaped:
  - list_messages: a pre-formatted str (format_messages_list, "No messages to display." when empty), or [] on a DB error. Return as str; [] becomes "".
  - get_last_interaction: str (format_message), or None on DB error / nothing found. Return str ("" for None).
  - list_chats, get_contact_chats: List[Chat] ([] on DB error).
  - search_contacts: List[Contact] ([] on DB error).
  - get_chat, get_direct_chat_by_contact: Optional[Chat].
  - get_message_context: MessageContext(message, before, after) dataclass; raises sqlite3.Error on DB error (convert to a generic tool error, no exception text returned).
  - Dataclasses go through dataclasses.asdict with datetimes as ISO strings. Builder must pick return annotations that MCPServer 2.x can validate (or set structured_output=False) and prove it in AC-02.
- Byte caps: strings (list_messages, get_last_interaction) are truncated as whole strings to result_max_bytes (UTF-8 safe cut) with a trailing "[truncated]" line. Structured results: each message/last_message content cut to content_max_chars, then trailing list items dropped until the JSON fits result_max_bytes, with "truncated": true. With limit 50 and context 5, list_messages can carry up to 550 messages, so the cap matters.
- Argument caps (clamp numbers, reject bad strings with a tool error): limit 1..50; page 0..200; context_before/context_after 0..5; get_message_context before/after 0..20; query <= 200 chars; jid/chat_jid/message_id <= 128 chars; sender_phone_number <= 32 chars of [+0-9] (also blocks LIKE wildcards in get_direct_chat_by_contact); after/before must parse with datetime.fromisoformat; sort_by in {last_active, name}.
- MCP transport: stateless_http=True, json_response=True (no server-side sessions, no long-lived streams); max_request_body_size = body_max_mcp; transport_security = TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=config.allowed_hosts, allowed_origins=config.allowed_origins).

## 7. Guard middleware and audit (guard.py), outermost on every request

Checks in order, first failure wins, every outcome audited:
1. Kill file: DISABLED exists -> 503.
2. Path and method allowlist: GET /.well-known/oauth-protected-resource/mcp, GET /.well-known/oauth-authorization-server, GET|POST /authorize, GET|POST /consent, POST /token, POST /register, POST /revoke, GET|POST|DELETE /mcp. Anything else (including OPTIONS) -> 404.
3. Host in allowed_hosts -> else 421.
4. Origin, if present, in allowed_origins -> else 403.
5. Client IP (7.1). Enforced on /mcp, /token, /register, /revoke, /.well-known/*. Not on /authorize and /consent (the owner's browser); those rely on TOTP, pending-request binding, CSRF checks and rate limits.
6. Rate limits (in-memory token buckets): one per-IP bucket rate_per_ip_per_min for all paths except POST /consent; POST /consent has its own consent_post_per_ip_per_min bucket; /register also has a global register_per_hour bucket. 429 with Retry-After. IP key is the resolved IP or "unknown".
7. Body cap: Content-Length above the per-path cap (body_max_oauth, body_max_mcp) -> 413; streamed bytes counted too.
8. Response headers on all responses: X-Content-Type-Options nosniff, Referrer-Policy no-referrer, Strict-Transport-Security max-age=31536000; Cache-Control no-store on /authorize, /consent, /token, /register, /revoke. Starlette debug off; 500s generic.

### 7.1 Client IP behind Tailscale Funnel

- Funnel terminates TLS in tailscaled on the Mac and proxies to 127.0.0.1:8765, so every TCP peer is loopback. The only source of the real client IP is a header tailscaled sets.
- Expected but UNVERIFIED: tailscaled sets X-Forwarded-For to the Funnel client's public IP, replacing any client-supplied value (Go ReverseProxy with a Rewrite hook strips inbound X-Forwarded-*). If it appends instead, a spoofed value shows up as an extra entry. If it passes client values through and adds nothing, the header is spoofable.
- Rule, fail closed: use client_ip_header only when the TCP peer is 127.0.0.1/::1 (local processes can forge it, but they can already read messages.db). Require exactly one comma-separated entry, a valid IPv4 address, and no Forwarded or X-Real-IP header. Any other shape -> IP "unknown" -> denied on allowlisted paths. "Exactly one" is safe under both replace and append semantics; it fails only under pass-through, which CP5 verification detects. IPv6 -> denied (Anthropic ranges are IPv4). Check with ipaddress.ip_address(ip) in ip_network(cidr).
- Verification on the real Funnel before relying on it (CP5, with approval to enable Funnel): see RUNBOOK steps in section 10. If verification fails, the service does not go live with ip_mode=enforce believed to protect anything; going live with ip_mode=off needs the user's explicit sign-off.

### 7.2 Audit log (in guard.py)

JSON lines to audit.log (0600, rotated). Fields: ts, event, ip (resolved or "unknown"), path, method, status, latency_ms, client_id, family id prefix (8 hex), token hash prefix (8 hex, never the token), tool name, argument keys present and caps applied, query length (not text), result item count and bytes, truncated flag. Never logged: message content, contact names, query text, JIDs or phone numbers, Authorization headers, cookies, codes, TOTP input.

Events: request, register_ok, register_denied, dcr_opened, dcr_closed, authorize_pending, consent_ok, consent_denied_by_user, consent_refused_stale_client, totp_fail, totp_replay, totp_locked, totp_hard_locked, code_issued, code_replay, token_issued, refresh_rotated, refresh_grace, refresh_reuse, family_revoked, ip_denied, host_denied, origin_denied, rate_limited, body_too_large, tool_call, startup, shutdown, kill_switch, forwarding_headers (only when log_forwarding_headers=true: values of X-Forwarded-For, X-Forwarded-Host, X-Forwarded-Proto, Forwarded, X-Real-IP, Host and Tailscale-* headers, on /.well-known requests only).

## 8. Kill switch (scripts/killswitch.sh)

One script, no required arguments, idempotent, every step runs even if an earlier one fails, prints results:
1. touch "$STATE/DISABLED" (first: 503 immediately; refuses to start, so login or launchd respawn cannot revive it).
2. tailscale funnel --https=443 off, bounded by a timeout so a hung tailscale cannot block the rest (does not touch other serve configs).
3. launchctl bootout gui/$(id -u)/com.local.whatsapp-mcp-remote.
4. .venv/bin/python -m wa_remote.admin revoke-all (direct sqlite: revoke all families, delete pending and codes, close DCR; works with the server down). --purge-clients also deletes clients.
5. Append kill_switch to audit.log; print final state (funnel status, bounded too, launchctl print exit code, active token count).
Re-enable is manual: remove DISABLED, bootstrap the agent, enable Funnel (with approval).

## 9. launchd (deploy/com.local.whatsapp-mcp-remote.plist)

LaunchAgent in ~/Library/LaunchAgents (user session, so the login Keychain is available). ProgramArguments: <REPO_ROOT>/remote/.venv/bin/python -m wa_remote.app. WorkingDirectory: the remote dir. EnvironmentVariables: WA_REMOTE_CONFIG only. RunAtLoad true, KeepAlive {SuccessfulExit: false}, ThrottleInterval 30, ProcessType Background, Umask 077 (63 decimal), StandardOutPath/StandardErrorPath = server.log in the state dir. No network keys; the 127.0.0.1 bind is enforced in code and tested. Installing the plist is a CP5 runbook step.

## 10. Checkpoints

CP1: core server and tools on localhost with fake data, no auth.
- pyproject + uv venv, config.py, tools.py, app.py with auth disabled only when a dev flag is set and public_host is unset (refused otherwise), fake DB fixtures, test_cp1_tools.py.
- Gate: AC-01..AC-05; whatsapp-mcp-server/ unchanged (hash before/after).

CP2: OAuth AS + TOTP.
- store.py, consent.py, admin.py (init-totp, add-client, open-dcr, revoke-all, unlock, prune); AuthSettings(issuer_url, resource_server_url, client_registration_options(enabled=True, valid_scopes, default_scopes), revocation_options(enabled=True), required_scopes, validate_token_resource=True).
- Gate: AC-10..AC-29.

CP3: hardening, audit, kill switch, plist.
- guard.py (with audit), logging setup, startup checks, killswitch.sh (tested with stub tailscale/launchctl on PATH), plist template.
- Gate: AC-30..AC-45.

CP4: end-to-end local test with a scripted OAuth client, incl. negative tests.
- test_cp4_e2e.py drives guard + SDK + provider + tools via httpx.ASGITransport with base_url https://<test public_host> and per-test X-Forwarded-For. Flow: 401 -> PRM -> AS metadata -> static client from admin add-client (and a DCR variant via open-dcr) -> /authorize -> GET /consent -> POST with TOTP from the monkeypatched secret -> code -> /token with PKCE -> initialize, tools/list, each tool -> refresh -> revoke -> 401. The unauthenticated /mcp check in the Funnel-less smoke test asserts exactly 401 (not a 401/404/405 set).
- Real-socket smoke: app.py on an ephemeral port listens on 127.0.0.1 only (lsof); bind 0.0.0.0 refused.
- Gate: AC-50..AC-62, full suite green, reviewer pass on the diff.

CP5: RUNBOOK.md, written, NOT executed. Funnel enable needs the user's explicit approval.
1. Confirm DISABLED absent; admin init-totp; set public_host in config.toml; admin add-client; install and bootstrap the plist.
2. tailscale up; with approval: tailscale funnel --bg --https=443 http://127.0.0.1:8765.
3. Header verification with log_forwarding_headers=true, from a non-tailnet network (phone hotspot), public IP from curl https://ifconfig.me:
   - curl https://<host>/.well-known/oauth-authorization-server -> expect 403; audit shows X-Forwarded-For = your IP, single entry.
   - same with -H 'X-Forwarded-For: 160.79.104.10' -> expect 403; audit shows only your IP (replace) or two entries (append). If it shows 160.79.104.10 as the only entry, header trust is broken: run killswitch, stop.
   - same with spoofed X-Real-IP and Forwarded -> 403.
   - Host as seen by the app: if it is the ts.net name, keep config. If tailscaled rewrites Host to 127.0.0.1:8765, set allowed_hosts = ["127.0.0.1:8765"] (used by both guard and the /mcp TransportSecuritySettings), restart, re-run this step, and note that Host checking then only defends against local DNS rebinding.
   - Set log_forwarding_headers=false, restart.
4. claude.ai: Settings > Connectors > Add custom connector, URL https://<host>/mcp, Advanced settings: client id and secret from add-client. Approve on the consent page with TOTP. Confirm audit shows Anthropic-range IPs on /token and /mcp and a tool call works.
   - If /token returns invalid_client: check the audit for the auth method; recreate the client with the other --auth-method.
   - If the flow fails with a redirect_uri error: read the error and the redirect_uri claude.ai sent (audit/authorize response). Only if it is https://claude.com/api/mcp/auth_callback, add it to allowed_redirect_uris, add https://claude.com to the consent CSP form-action, recreate the client, retry.
   - If claude.ai offers no client id/secret fields: admin open-dcr --minutes 10, connect immediately, verify the consent page shows a DCR client registered seconds ago, approve; DCR auto-closes after consent_ok.
   - If Anthropic's calls come from IPs outside the two ranges: update ranges from the official page; never widen to 0.0.0.0/0.
5. Record outcome (AC-70..AC-72). Rollback at any step: scripts/killswitch.sh.
- Inspection: sqlite3 "$STATE/auth.db" queries for clients, families, active tokens are listed in RUNBOOK.md.

## 11. Acceptance criteria and tests

Test id = AC id. (N) = negative test.

CP1 (test_cp1_tools.py)
- AC-01: tools/list returns exactly main.py's 8 tool names, each readOnlyHint true.
- AC-02: each tool returns the shape in section 6 from the fake DB: list_messages and get_last_interaction return str; list_chats, get_contact_chats, search_contacts return lists of dicts; get_chat and get_direct_chat_by_contact return dict or null; get_message_context returns {message, before, after}; datetimes are ISO strings; a forced DB error returns [] / "" / a generic tool error without exception text.
- AC-03 (N): an unreleased 1:1 chat and a blocklisted group never appear in any tool output, including get_chat by explicit JID, get_direct_chat_by_contact, search_contacts and get_message_context for a message id inside a hidden chat.
- AC-04 (N): limit=500 yields at most 50 results; context 99 clamped to 5; 1000-char query rejected; bad ISO date rejected; phone with % or _ rejected.
- AC-05: list_messages string above result_max_bytes is cut by bytes (valid UTF-8, ends with "[truncated]"); a structured result over the cap drops trailing items and sets truncated=true; content cut to content_max_chars.

CP2 (test_cp2_oauth.py)
- AC-10: static-client happy path issues code and tokens; expires_in 900; refresh token present; Cache-Control no-store.
- AC-11 (N, bad PKCE): wrong code_verifier -> invalid_grant; a following exchange of the same code with the correct verifier -> invalid_grant (code burned by the claim).
- AC-12 (N, wrong redirect): add-client and /register refuse any redirect other than the allowlisted one; /authorize with an unregistered redirect -> 400 with no redirect issued; /token with a different redirect_uri -> invalid_request.
- AC-13 (N, replayed code): second exchange of an already exchanged code -> invalid_grant, and the access and refresh tokens from the first exchange are revoked (access -> 401).
- AC-14 (N, replayed refresh): a rotated refresh token presented after refresh_grace_s -> invalid_grant and the whole family is revoked.
- AC-15: rotation returns a new refresh token and revokes the previous access token.
- AC-16: grace: old refresh token re-presented within 30 s while its successor is unused -> new pair issued, the first successor revoked; re-presented within 30 s after the successor was used -> family revoked; grace does not extend beyond the original rotated_at + 30 s.
- AC-17 (N, wrong resource): /authorize with resource=https://evil.example/mcp -> invalid_target; missing resource with require_resource=true -> invalid_target; a token row altered to another resource -> 401.
- AC-18 (N, expired token): access token past expiry (clock patched) -> 401 with WWW-Authenticate containing resource_metadata.
- AC-19 (N): code after code_ttl_s -> invalid_grant; expired pending -> consent 400.
- AC-20 (N, TOTP brute force): 5 wrong codes -> locked 15 min (correct code rejected while locked, accepted after); 10 failures in a day -> hard lock until admin unlock.
- AC-21 (N, TOTP replay): a code accepted once is rejected on a second consent in the same or adjacent step.
- AC-22 (N, CSRF): POST /consent with Origin https://evil.example, with no Origin and Sec-Fetch-Site cross-site, or with a wrong csrf value -> 403, no code issued.
- AC-23: Deny -> redirect with error=access_denied and the original state.
- AC-24 (N, DCR): /register refused when closed (default); after open-dcr it succeeds, and closes after the first consent_ok; refused after the window expires; refused beyond max_clients; refused for bad grant/response types.
- AC-25 (N, stale DCR client): DCR client that never consented and is older than pending_ttl_s -> /authorize access_denied; pruned on next startup/register.
- AC-26: consent page shows client name (HTML-escaped hostile name), client type, registration age, pending age and the 2-minute warning; CSP and frame headers present.
- AC-27: auth.db contains no raw code, access or refresh token (grep the file for issued values).
- AC-28: /revoke with a refresh token revokes its family.
- AC-29: admin revoke-all leaves zero active tokens and closes DCR; admin unlock clears hard lock.

CP3 (test_cp3_guard.py)
- AC-30 (N, non-allowlisted IP): X-Forwarded-For 8.8.8.8 on /mcp, /token, /register, /revoke, /.well-known/* -> 403.
- AC-31: X-Forwarded-For 160.79.104.10 and 153.61.208.5 pass.
- AC-32 (N, spoof shapes): two entries, empty, garbage, IPv6, extra Forwarded or X-Real-IP -> 403; non-loopback TCP peer -> header ignored -> 403.
- AC-33: /authorize and /consent reachable from a non-allowlisted IP.
- AC-34 (N, bad Host): Host evil.example on every path -> 421 (also on /mcp via TransportSecuritySettings).
- AC-35 (N): Origin https://evil.example on /mcp and /token -> 403.
- AC-36 (N): unknown path, OPTIONS, wrong method -> 404/405.
- AC-37 (N): per-IP, POST /consent and /register limits return 429 with Retry-After at configured thresholds; POST /consent traffic does not drain the per-IP bucket.
- AC-38 (N): body above cap, declared and streamed -> 413.
- AC-39: DISABLED -> 503 on every path; startup with DISABLED exits 0.
- AC-40 (N): startup refuses bind 0.0.0.0, http issuer, missing TOTP secret, missing scope temp views. Loose state dir or file permissions are auto-fixed to 0700/0600; startup refuses only if the chmod is ineffective, an entry is a symlink or not a regular file, or the owner is not the current user.
- AC-41: audit lines for a tool call contain tool name and counts but no message content, query text, JID, phone or token (grep log for fixture strings).
- AC-42: killswitch.sh with stub tailscale/launchctl calls funnel off, writes DISABLED, boots out, revokes all; second run is clean.
- AC-43: plist passes plutil -lint and contains no secrets.
- AC-44: security headers present on every response.
- AC-45: server.log and audit.log are 0600; mcp logger at WARNING (a tool call writes no arguments to server.log).

CP4 (test_cp4_e2e.py)
- AC-50: full scripted static-client flow from 401 discovery to all 8 tools, then refresh, then revoke -> 401.
- AC-51: DCR fallback flow via open-dcr succeeds once, then /register is closed.
- AC-52..AC-60: bad PKCE, wrong redirect, replayed code, replayed refresh, wrong resource, bad Host, non-allowlisted IP, expired token, TOTP brute force, each through the full middleware stack.
- AC-61: real socket listens on 127.0.0.1 only; 0.0.0.0 refused.
- AC-62: tests use only pytest tmp_path (never the real messages.db, Keychain item or state dir), and whatsapp-mcp-server/ is unchanged after the suite.

CP5 (manual, recorded in RUNBOOK.md)
- AC-70: Funnel header and Host verification recorded before connector use.
- AC-71: claude.ai connector connects with the static client, lists 8 tools, tool call audited with an Anthropic-range IP.
- AC-72: killswitch on the live setup leaves Funnel off, service stopped, DISABLED present, zero active tokens.

## 12. Open risks

1. Funnel client-IP trust is unverified. If tailscaled forwards client X-Forwarded-For untouched, the IP allowlist is spoofable. Design fails closed and CP5 verifies before go-live; until then the allowlist is not a guarantee.
2. The allowlist only separates Anthropic from non-Anthropic traffic; any claude.ai user passes it. Real gates: static confidential client secret, closed DCR, TOTP consent.
3. Claude Duet support for custom connectors (redirect URI, source IPs, client id/secret fields) is unconfirmed; mismatches fail closed and need deliberate config changes.
4. Unconfirmed claude.ai details: whether Advanced settings client id/secret are available in this account, which token auth method Claude uses, whether it sends resource, whether it retries refreshes. Each has a runbook branch; none is relaxed pre-emptively.
5. SDK gaps: no CIMD; client secrets compared in plaintext and so stored unhashed; /token resource not visible to the provider. Re-review on any mcp upgrade (3.0 changes the validate_token_resource default).
6. Lockout is a DoS lever for anyone able to create pending requests (needs a valid client_id); recovery is local admin unlock.
7. Prompt injection: group messages are written by third parties and flow into Claude's context. Read-only limits direct damage, but with write-capable connectors (Gmail send, Drive, Notion) in the same conversation, injected text could exfiltrate WhatsApp content. Recommend not combining them in one chat.
8. Third-party PII: group messages expose other members' sender JIDs, i.e. their phone numbers, plus names and content, to Anthropic under the account's data policies.
9. released.txt matching in whatsapp.py uses LIKE prefix patterns built from file entries without escaping % or _; an entry containing _ or % releases more 1:1 chats than intended (_ matches any character). Owner-controlled file, but the remote server inherits it; AC-03 guards current fixtures only. Keep entries to exact JIDs/digits.
10. Funnel hostnames are public (certificate transparency); expect scanning. Guard returns 404/403 cheaply; watch audit.log volume.
11. TOTP secret lives in process memory and is readable via the security CLI in the user session; a compromised user account defeats it (it also reads messages.db directly, so no new exposure).
12. 30 s refresh grace gives a thief who steals a just-rotated refresh token a short window; detection still triggers on the next refresh by the other party.

# Runbook: go-live, scope upgrade, ChatGPT & Claude setup, and rollback

> **DO NOT RUN ANYTHING IN THIS FILE until the user explicitly approves.**
> Turning Tailscale Funnel on or modifying live credentials/state requires explicit user confirmation. Stop at any step and run the kill switch (section 9) if something looks wrong.

Paths used below (adjust only if the project moves):

    REMOTE=<REPO_ROOT>/remote
    STATE="$HOME/Library/Application Support/whatsapp-mcp-remote"
    LABEL=com.local.whatsapp-mcp-remote
    PY="$REMOTE/.venv/bin/python"

Every admin command runs from `$REMOTE`: `cd "$REMOTE" && "$PY" -m wa_remote.admin <command>`. The server reads its settings and `openai-connectors.json` once at start, so any change to `config.toml`, OpenAI IP ranges, or the TOTP secret needs a restart: `launchctl kickstart -k gui/$(id -u)/$LABEL`.

## 0. What this is and what it is not

A single-user, **strictly read-only** MCP server for the **11 WhatsApp archive read tools** (`search_contacts`, `list_chats`, `list_messages`, `get_chat`, `get_direct_chat_by_contact`, `get_contact_chats`, `get_last_interaction`, `get_message_context`, `get_message_revisions`, `get_media`, `get_archive_status`), bound to `127.0.0.1:8765`, reached from **claude.ai** and **ChatGPT Web (`chatgpt.com`)** through Tailscale Funnel.

Security posture:
- **Strictly read-only**: zero WhatsApp send, edit, delete, or mark-read capabilities.
- **Data scope**: backed by `archive_reader.py` (`mode=ro`, `PRAGMA query_only=ON`, fail-closed blocklist across chats, senders, names, and verified PN/LID aliases, explicit column allowlists). Exposes unblocked groups, unblocked DMs, edits, retained deleted originals, and bounded remote media/document extraction — **never** local macOS filesystem paths, `file://` URIs, CDN URLs, media keys, direct paths, or raw exceptions.
- **Routine isolation**: scheduled `routine/` stays pinned to the 8-tool restricted stdio `main.py` and excludes this expanded Funnel connector.
- **Network enforcement**: `ip_mode = "enforce"` combining static Anthropic CIDRs (`160.79.104.0/21`, `153.61.208.0/20`) and validated OpenAI connector IPv4 CIDRs (`$STATE/openai-connectors.json`).
- **OAuth scope**: `whatsapp.archive.read` (legacy `whatsapp.read` grants and clients are rejected everywhere). Separate per-provider static confidential clients enforce single exact callbacks (`claude.ai` vs `chatgpt.com`) with RFC 9207 `iss` and strict RFC 8707 `resource` binding.

Known residual risk (prompt injection): WhatsApp messages and documents are untrusted content. Do not combine this connector with write-capable connectors (Gmail, Drive, Notion) in the same conversation.

## 1. Preparation & Scope Migration (local only)

1. Confirm the kill file is absent: `ls "$STATE/DISABLED"` should say no such file.
2. Verify `config.toml` has `public_host` set, `ip_mode = "enforce"`, `openai_ip_file = "openai-connectors.json"`, both redirect URIs (`https://claude.ai/api/mcp/auth_callback` and `https://chatgpt.com/connector_platform_oauth_redirect`), and the media budget limits (`media_raw_max_bytes = 524288`, `media_result_max_bytes = 786432`, `document_text_max_bytes = 16384`, `media_input_max_bytes = 8388608`, `media_concurrency = 2`).
3. Ensure state directory and log permissions exist before bootstrapping launchd:

       mkdir -p "$STATE" && chmod 700 "$STATE"
       touch "$STATE/server.log" && chmod 600 "$STATE/server.log"

4. **Refresh OpenAI connector IPv4 ranges** (required before starting while `openai_ip_file` is configured and `ip_mode = "enforce"`):

       cd "$REMOTE" && "$PY" -m wa_remote.admin refresh-openai-ips

   This downloads `https://openai.com/chatgpt-connectors.json` over HTTPS, strictly validates every IPv4 CIDR (rejecting empty, non-IPv4, `< /8`, private/loopback/multicast/reserved ranges), and atomically writes `0600` `$STATE/openai-connectors.json`. On any failure, the last-known-good file is preserved untouched.
5. **Upgrading from legacy `whatsapp.read`?** Revoke all legacy grants and purge legacy clients before enabling expanded archive access so fresh TOTP consent is required for `whatsapp.archive.read`:

       cd "$REMOTE" && "$PY" -m wa_remote.admin revoke-all --purge-clients

6. Initialize TOTP (first-time setup only; stored in login Keychain):

       cd "$REMOTE" && "$PY" -m wa_remote.admin init-totp

7. **Create separate static confidential clients** (keep outputs; shown once; `max_clients = 3`):

       # Claude.ai client (bound strictly to https://claude.ai/api/mcp/auth_callback)
       cd "$REMOTE" && "$PY" -m wa_remote.admin add-client --provider claude --name "claude.ai" --auth-method client_secret_post

       # ChatGPT Web client (bound strictly to https://chatgpt.com/connector_platform_oauth_redirect)
       cd "$REMOTE" && "$PY" -m wa_remote.admin add-client --provider chatgpt --name "chatgpt.com" --auth-method client_secret_basic

   Note: `client_secret_basic` works cleanly even when a client omits duplicate `client_id` from POST form bodies. If a provider sends credentials in the form body instead of `Authorization: Basic`, audit.log records `auth_method` on `/token` so you can recreate that client with `--auth-method client_secret_post`.
8. Run the test suite from `$REMOTE`:

       cd "$REMOTE" && "$PY" -B -m pytest -q

## 2. Install / Restart the LaunchAgent

First-time install (copy the example template and replace `/path/to/whatsapp-mcp-archive` and `YOUR_USER` placeholders first):

    cp "$REMOTE/deploy/com.local.whatsapp-mcp-remote.plist.example" "$REMOTE/deploy/$LABEL.plist"
    # Edit $REMOTE/deploy/$LABEL.plist to substitute your local paths & label
    cp "$REMOTE/deploy/$LABEL.plist" ~/Library/LaunchAgents/
    plutil -lint ~/Library/LaunchAgents/$LABEL.plist
    launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/$LABEL.plist
    launchctl print gui/$(id -u)/$LABEL | head -30

Restart after config, client, TOTP, or OpenAI IP refresh changes:

    launchctl kickstart -k gui/$(id -u)/$LABEL

Local smoke test (loopback only):

    # Anthropic IP -> 200, check exact issuer equality & RFC 9207 flag
    curl -s -H "Host: <public_host>" -H 'X-Forwarded-For: 160.79.104.10' \
      http://127.0.0.1:8765/.well-known/oauth-authorization-server
    curl -s -H "Host: <public_host>" -H 'X-Forwarded-For: 160.79.104.10' \
      http://127.0.0.1:8765/.well-known/oauth-protected-resource/mcp

    # Unallowlisted / missing IP -> 403
    curl -s -o /dev/null -w '%{http_code}\n' -H "Host: <public_host>" \
      http://127.0.0.1:8765/.well-known/oauth-authorization-server

    # Confirm loopback-only bind
    lsof -nP -iTCP:8765 -sTCP:LISTEN

Verify in the metadata JSON:
- `authorization_response_iss_parameter_supported` is `true`.
- `issuer` in `/.well-known/oauth-authorization-server` equals `authorization_servers[0]` in `/.well-known/oauth-protected-resource/mcp` byte-for-byte (`https://<public_host>`, no trailing slash mismatch).
- `scopes_supported` is `["whatsapp.archive.read"]`.

## 3. Log rotation

- `audit.log` is rotated by the app (10 MB x 5, `0600`).
- `server.log` is written by launchd (warnings/errors only). Check `ls -l "$STATE"` periodically.

## 4. Enable Funnel (NEEDS EXPLICIT USER APPROVAL)

    tailscale funnel --bg --https=443 http://127.0.0.1:8765
    tailscale funnel status

### 4.1 Verify forwarded-header behaviour before connecting (AC-70)

From a non-tailnet network (phone hotspot):
1. Set `log_forwarding_headers = true` in `config.toml` and restart.
2. `curl -i https://<public_host>/.well-known/oauth-authorization-server`: expect `403`; `audit.log` must show `X-Forwarded-For` equal to your real public IP (single entry).
3. Repeat with `-H 'X-Forwarded-For: 160.79.104.10'`: expect `403`; `audit.log` must NOT show only the spoofed IP (if it does, run the kill switch and stop).
4. Repeat with spoofed `X-Real-IP` and `Forwarded`: expect `403`.
5. Set `log_forwarding_headers = false` and restart.

## 5. Connect claude.ai (AC-30 / AC-71)

1. In claude.ai: **Settings > Connectors > Add custom connector**.
   - URL: `https://<public_host>/mcp`
   - Advanced settings: paste the **Claude** `client_id` and `client_secret` from step 1.7.
2. Click **Connect**: verify the consent page shows **Verified provider: Claude**, scope `whatsapp.archive.read`, and the expanded access disclosure (groups, private DMs, edits, retained deleted originals, media). Enter your 6-digit TOTP code and click **Approve**.
3. **Hosted smoke test (Claude)**:
   - Confirm 11 read-only tools are discovered (`list_chats`, `get_message_revisions`, `get_media`, `get_archive_status`, etc.).
   - Ask Claude to call `get_archive_status` and `list_chats` (verify unblocked DM + group visibility, blocked chats absent).
   - **Photo retrieval**: pick a recent image message and ask Claude to call `get_media(chat_jid=..., message_id=..., output="image")` — confirm Claude renders/describes the photo and no local path appears.
   - **Document retrieval**: pick a recent PDF/DOCX/text attachment and ask Claude to call `get_media(chat_jid=..., message_id=..., output="document")` — confirm bounded text extraction works and no local path appears.
   - Check `$STATE/audit.log`: confirm Anthropic IP, `tool_call` events with `media_output`/`media_status`/`bytes`, and zero filenames, extracted text, base64, paths, or tokens.

## 6. Connect ChatGPT Web (AC-30)

1. In ChatGPT Web (`chatgpt.com`): **Settings > Connectors (Apps & Connectors) > Create / Add custom MCP connector** (Developer Mode if required by workspace plan).
   - Server URL: `https://<public_host>/mcp`
   - Authentication: **OAuth** -> enter the **ChatGPT** `client_id` and `client_secret` from step 1.7.
   - (If ChatGPT does not display static client fields, use temporary provider-scoped DCR: `cd "$REMOTE" && "$PY" -m wa_remote.admin open-dcr --provider chatgpt --minutes 10`, connect immediately, and confirm DCR auto-closes after consent.)
2. Click **Connect**: verify the consent page shows **Verified provider: ChatGPT**, `Redirects to: chatgpt.com`, scope `whatsapp.archive.read`, and the expanded access disclosure. Approve with your 6-digit TOTP code.
3. **Hosted smoke test (ChatGPT)**:
   - Confirm 11 read-only tools are discovered.
   - Run `get_archive_status`, `list_chats`, and `get_message_revisions` on an edited/revoked test message.
   - **Photo retrieval**: call `get_media(chat_jid=..., message_id=..., output="image")` on a photo attachment — verify ChatGPT receives the bounded `ImageContent` and describes the image with zero leaked local paths.
   - **Document retrieval**: call `get_media(chat_jid=..., message_id=..., output="document")` on a PDF/DOCX/text attachment — verify ChatGPT summarizes extracted text with zero leaked local paths.
   - Check `$STATE/audit.log`: confirm OpenAI connector IP on `/token` and `/mcp`, `tool_call` entries for `get_media` (`media_output`, `media_status`, `bytes`), and zero sensitive content or paths.

### Troubleshooting branches

- **A. `/token` returns `invalid_client`**: check `auth_method` in `audit.log` (`post` vs `basic`), remove that client (`admin remove-client <id>`), and recreate with the matching `--auth-method`.
- **B. `ip_denied` for legitimate ChatGPT calls**: OpenAI may have rotated ranges. Run `admin refresh-openai-ips` and restart (`launchctl kickstart -k gui/$(id -u)/$LABEL`). Never widen to `0.0.0.0/0`.
- **C. Locked out of consent**: 5 consecutive wrong codes lock for 15 minutes; 10 in one UTC day hard-lock until `admin unlock`.
- **D. `invalid_target` on `/authorize` or `/token`**: keep `require_resource = true` by default; only if audit logs confirm a client omits `resource`, consider setting `require_resource = false` and restarting (wrong `resource` values are always refused).

## 7. Inspection (read-only queries)

    sqlite3 "$STATE/auth.db"
    .headers on
    .mode column
    select client_id, source, created_at, consented_at from clients;
    select family_id, client_id, datetime(created_at,'unixepoch') created, datetime(max_expires_at,'unixepoch') max_exp, revoked_at, revoke_reason from families;
    select kind, family_id, client_id, scopes, datetime(expires_at,'unixepoch') expires, status from tokens where status='active';
    select count(*) as active_tokens from tokens where status='active';
    select * from totp_state;
    select key, value from settings where key in ('dcr_open_until','dcr_provider');

## 8. Routine operations

- Refresh OpenAI connector IPs: `admin refresh-openai-ips`, then `launchctl kickstart -k gui/$(id -u)/$LABEL`.
- Revoke all sessions & close DCR: `admin revoke-all` (add `--purge-clients` to delete clients too).
- Remove one client: `admin remove-client <client_id>`.
- Clear expired rows: `admin prune` (also runs at every start).
- Restart service: `launchctl kickstart -k gui/$(id -u)/$LABEL`.

## 9. Kill switch and rollback (AC-72)

    "$REMOTE/scripts/killswitch.sh"            # add --purge-clients to also delete clients

Expected end state: `tailscale funnel status` shows nothing on 443, `launchctl print gui/$(id -u)/$LABEL` fails (not loaded), `$STATE/DISABLED` exists, active tokens: `0`.

## 10. Record of go-live & hosted smoke tests (AC-30, AC-70..AC-72)

> **Privacy note:** Copy this checklist into an ignored local file (e.g., `remote/RUNBOOK.local.md`) before filling in live hostnames or operational dates so they are never committed.

- [ ] AC-70 Header and Host verification: X-Forwarded-For behaviour: ______ ; Host seen: ______ ; date: ______
- [ ] AC-30 / AC-71 claude.ai connected (`whatsapp.archive.read`, 11 tools, photo + document retrieval verified, Anthropic IP audited): date: ______
- [ ] AC-30 ChatGPT Web connected (`whatsapp.archive.read`, 11 tools, photo + document retrieval verified, OpenAI IP audited): date: ______
- [ ] AC-72 Kill switch verified on live setup: date: ______

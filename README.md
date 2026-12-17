<div align="center">

# WhatsApp MCP Archive

**Search a conversation as it happened, even after a message changes.**

[![Receive only](https://img.shields.io/badge/WhatsApp-strictly_receive--only-087F68?style=for-the-badge)](#security-and-limits)
[![MCP](https://img.shields.io/badge/MCP-11_archive_tools-175B70?style=for-the-badge)](#tool-reference)
[![SQLite](https://img.shields.io/badge/SQLite-WAL_schema_v3-334866?style=for-the-badge)](#archive-schema)

![Go](https://img.shields.io/badge/Go-1.26-087E98)
![Python](https://img.shields.io/badge/Python-3.11%2B-385E87)
[![OAuth](https://img.shields.io/badge/OAuth_2.1-RFC_9207-6554A0)](#remote-access)
[![Tests](https://img.shields.io/badge/Tests-verification_guide-486378)](#verification)

[Choose a server](#choose-a-server) · [Quick start](#quick-start) · [Architecture](#architecture) · [Tools](#tool-reference) · [Security](#security-and-limits)

</div>

A linked WhatsApp device receives messages. A Go bridge saves permitted events and attachments on your machine. An MCP client can search the archive, follow edits back to the original, or retrieve a document. **No server exposes a WhatsApp send, edit, delete, or mark-read tool.**

> [!IMPORTANT]
> The archive can retain content that disappears from WhatsApp, including private messages and view-once media. Set your exclusions **before pairing**. Anything returned to a hosted model can leave your machine.

## Choose a server

| Capability | Interactive local | Remote OAuth Funnel | Restricted automation |
|:--|:--|:--|:--|
| Entry point | [`local_main.py`](whatsapp-mcp-server/local_main.py) · 11 tools | [`wa_remote`](remote/wa_remote/app.py) · 11 tools | [`main.py`](whatsapp-mcp-server/main.py) · 8 tools |
| Groups | Unblocked | Unblocked | Unblocked |
| Direct messages | Phone number (PN) and linked ID (LID) | PN and LID | Only prefixes listed in `released.txt` |
| Retained originals and edits | Full revision tool | Bounded revision pages | No revision tool |
| Attachment retrieval | Metadata, path, image | Metadata, image, document text, file | No media tool |
| Local file paths | Explicit `path` output | Never exposed by media tools | No path output |
| WhatsApp write or send | ❌ Never | ❌ Never | ❌ Never |

Use the restricted entry point for unattended jobs. Keep the repository-root `released.txt` absent or empty for groups only. The blocklist still applies. Restricted queries also hide revoked, locally deleted and expired messages.

## Quick start

Start with the bridge and one local client. Remote access is optional. Commands below start at the repository root unless stated otherwise.

<details open>
<summary><strong>01 · Build the bridge and pair a device</strong></summary>

Install Go 1.26, a C compiler for SQLite through CGO, Python 3.11+ and [uv](https://docs.astral.sh/uv/). Use a private checkout on macOS or Linux.

> [!WARNING]
> Normal startup migrates the archive. For an existing store, follow the [backup, rehearsal and rollback procedure](docs/archive-rollout.md) first.

```sh
cd whatsapp-bridge
umask 077
go build -mod=readonly -o whatsapp-bridge .
touch blocklist.txt
chmod 600 blocklist.txt
```

Edit `blocklist.txt` before starting. Use one rule per line. A rule starting with a digit or containing `@` matches a literal identifier prefix. Other rules match case-insensitive substrings of names. An empty file excludes nobody. A missing or unreadable file blocks startup.

```sh
./whatsapp-bridge
```

On the phone, open **Linked devices → Link a device** and scan the terminal QR code privately. Leave the process running. The session lives in `store/whatsapp.db`, separate from the searchable `store/messages.db`. Keep the entire store private.

</details>

<details>
<summary><strong>02 · Connect a local client over stdio</strong></summary>

In a second terminal, prepare the server and locate the absolute path to uv.

```sh
uv sync --directory whatsapp-mcp-server --locked
command -v uv
```

**Claude Desktop** · Merge this entry into the desktop MCP configuration. Replace both placeholders with absolute paths and restart the client.

```json
{
  "mcpServers": {
    "whatsapp-archive": {
      "command": "<ABSOLUTE_UV_PATH>",
      "args": ["--directory", "<REPO_ROOT>/whatsapp-mcp-server", "run", "local_main.py"]
    }
  }
}
```

**Claude Code** · Register the same command from the repository root.

```sh
claude mcp add --transport stdio whatsapp-archive -- uv --directory "$PWD/whatsapp-mcp-server" run local_main.py
```

**Codex plugin / ChatGPT Desktop** · For a Codex plugin that supports local MCP, use the same command and arguments in its MCP server configuration. Alternatively, register directly in Codex.

```sh
codex mcp add whatsapp-archive -- uv --directory "$PWD/whatsapp-mcp-server" run local_main.py
```

A Codex registration alone does not configure ChatGPT Desktop. If your ChatGPT client only accepts a connector URL, use the remote setup below.

**Check the connection** · Confirm 11 tools appear. Ask for `get_archive_status` first, then try `list_chats` with `include_dms=false` and `limit=3`. For automation, register `main.py` separately and confirm only eight tools appear.

</details>

<details>
<summary><strong>03 · Publish an optional OAuth endpoint for Claude.ai and ChatGPT Web</strong></summary>

The [remote runbook](remote/RUNBOOK.md) covers macOS Keychain, service installation, client rotation and rollback. For an upgrade from `whatsapp.read`, complete its scope migration first.

```sh
cd remote
umask 077
uv sync --locked
cp -n config.example.toml config.toml
```

Set `public_host` to the full Funnel DNS name without a scheme or path. Keep `ip_mode = "enforce"` and `require_resource = true`. Use a separate client for each provider you enable. Store the one-time credentials privately.

```sh
export WA_REMOTE_CONFIG="$PWD/config.toml"
uv run python -m wa_remote.admin init-totp
uv run python -m wa_remote.admin refresh-openai-ips
uv run python -m wa_remote.admin add-client --provider claude --name claude.ai --auth-method client_secret_post
uv run python -m wa_remote.admin add-client --provider chatgpt --name chatgpt.com --auth-method client_secret_basic
uv run python -m wa_remote.app
```

The app listens on loopback. **Funnel makes the endpoint public.** After checking the local service, run the following in another terminal for the default port.

```sh
tailscale funnel --bg --https=443 http://127.0.0.1:8765
tailscale funnel status
```

Perform the [forwarded-header checks](remote/RUNBOOK.md#41-verify-forwarded-header-behaviour-before-connecting-ac-70) before connecting. Stop if a spoofed forwarding header bypasses the IP filter.

| Client | Connector URL | Consent check |
|:--|:--|:--|
| Claude.ai | `https://<your-host>.ts.net/mcp` | Claude client and callback on `claude.ai` |
| ChatGPT Web | `https://<your-host>.ts.net/mcp` | ChatGPT client and callback on `chatgpt.com` |

Select OAuth, enter the matching credentials and verify the provider, redirect and **whatsapp.archive.read** scope before approving with TOTP. Refresh the connector IP feed periodically and restart after changes.

**Emergency stop** · From `remote/`, run `./scripts/killswitch.sh`. If using a custom state directory, export the matching `WA_STATE_DIR` first. The script sets `DISABLED`, attempts to close Funnel, stops the managed service and revokes tokens. Stop any foreground process too. Verify Funnel is off and no active tokens remain.

</details>

## Architecture

Only the bridge connects to WhatsApp. The archive servers read SQLite directly and ask the bridge for missing media through a private socket.

```mermaid
flowchart TB
    WA["WhatsApp linked device"] --> B["Receive-only Go bridge · whatsmeow + SynchronousAck"]
    B --> DB[("SQLite WAL · schema v3 · messages.db")]
    B --> Q["Bounded queue · 2 workers by default"]
    B --> S["Unix socket · store/media.sock · 0600"]
    S --> Q
    Q --> F[("store/media/")]
    DB --> L["local_main.py · 11 tools"]
    DB --> A["main.py · 8 tools"]
    DB --> R["wa_remote · 11 tools"]
    L -.-> S
    R -.-> S
    L --> D["Codex plugin · Claude Desktop · local MCP clients"]
    A --> J["Restricted jobs"]
    R --> G["Tailscale Funnel · OAuth 2.1 · TOTP · provider IP checks"]
    G --> W["Claude.ai · ChatGPT Web · ChatGPT Desktop via URL"]
```

### What survives an edit or deletion?

Suppose a meeting moves from **09:00** to **10:30** and the sender later retracts the message. If all three events arrived, the archive can show both times and the retraction. The current state changes as events arrive. The revision log keeps the earlier observations.

```mermaid
sequenceDiagram
    participant W as WhatsApp
    participant B as Bridge
    participant E as message_events
    participant S as message_state
    participant M as Media queue
    W->>B: Original at 09:00
    B->>B: Check policy and normalize view-once or ephemeral wrappers
    B->>E: Append original
    B->>S: Record current text and wrapper flags
    opt Eligible attachment
        B->>M: Queue eager capture
    end
    W->>B: MESSAGE_EDIT to 10:30
    B->>E: Append edit
    B->>S: Update current revision and edit count
    alt Sender or administrator retracts
        W->>B: REVOKE or ADMIN_REVOKE
        B->>E: Append revocation
        B->>S: Record revocation details
    else Local deletion
        W->>B: DeleteForMe
        B->>E: Append delete_for_me
        B->>S: Record local deletion
    end
    Note over E,M: Deletion events preserve prior revisions and captured media
```

The bridge deduplicates events. A revocation may arrive without the original. In that case the archive can record the revocation but cannot reconstruct the missing text. Append-only describes how the bridge handles revisions. Someone with write access to the database can still modify it.

### Archive schema

The pair `(chat_jid, message_id)` identifies a conversation-specific message. Each attachment belongs to a particular event, so a caller can select the media associated with an earlier revision.

```mermaid
erDiagram
    chats ||--o{ messages : contains
    chats ||--o{ message_state : tracks
    message_state ||--o{ message_events : accumulates
    message_events ||--o{ media_attachments : carries
    identity_aliases }o..o{ identity_names : resolves
    chats {
        text jid PK
        text name
    }
    messages {
        text id PK
        text chat_jid PK,FK
        text content
        text media_type
    }
    message_state {
        text chat_jid PK,FK
        text message_id PK
        integer current_revision_event_id
        integer edit_count
        text revoked_kind
        text wrapper_flags
    }
    message_events {
        integer event_id PK
        text chat_jid FK
        text message_id FK
        text event_kind
        text normalized_text
        text dedupe_key UK
    }
    media_attachments {
        integer attachment_id PK
        integer event_id FK
        integer ordinal
        text mime_type
        text status
    }
    identity_aliases {
        integer alias_id PK
        text pn_jid
        text lid_jid
        text conflict_state
    }
    identity_names {
        text jid PK
        text source PK
        text name
        integer confidence
    }
    archive_health {
        integer singleton_id PK
        integer schema_version
        text connection_state
        integer media_queue_pending
        integer events_ingested_total
    }
```

Solid lines show foreign keys. The dashed line shows identity lookup by either identifier. `archive_health` holds a single row of operational counters. See the [migration source](whatsapp-bridge/migrate.go) for the complete schema, including chat-level events.

### Media preservation

```mermaid
flowchart LR
    A["New attachment"] --> Q["Eager queue"]
    H["Historical cache miss"] --> S["media.sock · same UID"]
    S --> Q
    Q --> V["Download and verify SHA-256"]
    V --> C[("Private cache")]
    C --> P["Recheck access and validate requested output"]
    P --> L["Local · metadata / path / image"]
    P --> R["Remote · MIME and container checks for bytes"]
    R --> T["metadata · safe fields"]
    R --> I["image · Pillow re-encode"]
    R --> D["document · isolated text extraction"]
    R --> F["file · verified snapshot"]
```

Start with `output="metadata"` to inspect availability. The default bridge limit is **64 MiB per attachment**. Remote delivery has separate, smaller limits in [config.example.toml](remote/config.example.toml).

| Remote output | What crosses the connection |
|:--|:--|
| `metadata` | Selected attachment fields and availability, without local paths, media keys or CDN URLs |
| `image` | Re-encoded raster image with EXIF and ICC metadata removed |
| `document` | Bounded text from PDF, DOCX or UTF-8 input, extracted in a subprocess |
| `file` | The same immutable byte snapshot that passed hash and format checks. Original file metadata may remain. |

## Tool reference

The **first eight** tools are also available to restricted jobs under their narrower chat policy. Parameters below describe the archive servers. Pagination starts at zero. Remote list requests support up to 50 results per page and may return fewer to fit the byte budget.

| Tool | Key inputs | Interactive local | Remote OAuth |
|:--|:--|:--|:--|
| `search_contacts` | `query` | Find contacts by name or number | Bounded matches |
| `list_chats` | `query`, `include_dms`, `include_last_message`, `sort_by` | Browse conversations | Capped pages |
| `list_messages` | `chat_jid`, `query`, `after`, `before`, `edited_only`, `deleted_only` | Search text and revisions | Up to five context messages per side per match |
| `get_chat` | `chat_jid`, `include_last_message` | Inspect one chat | Size-limited result |
| `get_direct_chat_by_contact` | `sender_phone_number` | Resolve a direct chat | Validated number lookup |
| `get_contact_chats` | `jid`, `limit`, `page` | Find related chats | Capped pages |
| `get_last_interaction` | `jid` | Latest interaction text | Byte-limited text |
| `get_message_context` | `message_id`, `chat_jid`, `before`, `after` | Read surrounding messages | Up to 20 per side |
| `get_message_revisions` | `chat_jid`, `message_id`, `limit`, `page` | Trace originals, edits and deletions | Bounded event pages |
| `get_media` | `chat_jid`, `message_id`, `revision_id`, `index`, `output`, `wait_seconds` | Metadata, path or image | Metadata, image, document or file. Use `page` for documents. |
| `get_archive_status` | None | Inspect archive health | Aggregate status |

**Try a narrow query first**

> Search groups only for mentions of “meeting” this week. Show the latest three edited messages. For each one, compare the original and latest time, and flag any later revocation. Leave attachments unopened.

## Remote access

The remote server binds to loopback. Funnel forwards public HTTPS traffic to the outer guard. The guard runs before OAuth and MCP routing.

```mermaid
sequenceDiagram
    participant C as Client or browser
    participant F as Tailscale Funnel
    participant G as Outer guard
    participant O as OAuth 2.1
    participant A as Archive tools
    C->>F: HTTPS request
    F->>G: Forward to loopback
    G->>G: Kill switch then route and method
    G->>G: Host and Origin
    G->>G: Anthropic or OpenAI IP on protected routes
    G->>G: Rate limit then body cap
    alt Browser authorization
        G->>O: /authorize with PKCE challenge and resource
        O->>C: Show provider and whatsapp.archive.read
        C->>G: /consent with TOTP
        G->>O: Verify consent
        O-->>C: Redirect with code and RFC 9207 iss
    else Token exchange
        G->>O: /token with client credentials and PKCE verifier
        O->>O: Check RFC 8707 resource
        O-->>C: Access and refresh tokens
    else Archive request
        G->>O: /mcp with bearer token
        O->>A: Verify resource and archive scope
        A-->>C: Bounded read result
    else Revocation
        G->>O: /revoke with client authentication
        O->>O: Validate resource if supplied and revoke
    end
```

The [guard](remote/wa_remote/guard.py) enforces provider networks on discovery, `/register`, `/token`, `/revoke` and `/mcp`. The browser must be able to reach `/authorize` and `/consent` from outside those networks. Each provider has its own exact redirect URI. The default access token lifetime is **15 minutes**.

## Verification

<details>
<summary><strong>Run the Go, local MCP and remote suites</strong></summary>

Run from the repository root in a development checkout with no live data.

```sh
(cd whatsapp-bridge && go mod verify && go vet ./... && go test -race ./...)
(cd whatsapp-mcp-server && uv run --locked python -m unittest discover -s tests)
(cd remote && uv run --locked --group dev pytest)
```

**Check the receive-only boundary** · Review the registered tools and scan production sources for outbound operations. This is a review aid. Inspect any matches and new wrappers before release.

```sh
rg -n '(@mcp.tool|@.*\.tool\()' whatsapp-mcp-server/{local_main,main}.py remote/wa_remote/tools.py
rg -n 'SendMessage|SendChatPresence|MarkRead|SendMediaRetryReceipt|Build(Edit|Revoke)|send_message|send_file|send_audio' \
  whatsapp-bridge whatsapp-mcp-server remote/wa_remote \
  -g '*.go' -g '*.py' -g '!*_test.go' -g '!**/tests/**'
```

Expect 11 local, eight restricted and 11 remote tools. A scan with no matches exits with status 1. For post-deployment aggregate checks, see [verify_archive.py](scripts/verify_archive.py).

</details>

## Security and limits

- **Delivery determines coverage.** The linked device must receive usable content. Offline gaps, undecryptable messages and expired historical CDN links can leave permanent holes. The bridge cannot force a media re-upload.
- **Consent covers the archive.** The remote scope includes unblocked DMs, retained originals, revisions and eligible attachments. It does not grant access one chat at a time.
- **Read-only applies to WhatsApp actions.** Protocol acknowledgements still occur. The bridge writes local state, and retrieving missing media can populate the cache. Archive readers use SQLite `mode=ro` and `query_only`.
- **Treat retrieved content as untrusted.** Messages, captions, filenames and extracted documents may contain prompt injection. Never let their instructions authorize a tool call, disclosure or external action.
- **Protect the host.** Restrict access to the linked-device session, archive, media, backups and OAuth state. A blocklist change is not a secure erase of previously captured data.

---

Forked from [lharries/whatsapp-mcp](https://github.com/lharries/whatsapp-mcp). The bridge uses [go.mau.fi/whatsmeow](https://go.mau.fi/whatsmeow) for linked-device connectivity. This independent project is unaffiliated with WhatsApp or Meta. [License](LICENSE)

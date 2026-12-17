# WhatsApp MCP Archive Rollout & Rollback Runbook (CP4)

This runbook covers the live rollout of the upgraded receive-only WhatsApp archive, local 11-tool MCP server (`local_main.py`), Codex plugin (`0.2.0`), Claude Desktop, restricted `routine/` isolation (`main.py`), and 11-tool remote Tailscale Funnel server (`wa_remote`) with Claude.ai + ChatGPT Web OAuth support.

## Pre-Rollout Invariants

- All automated verification suites green before touching live services:
  - Go bridge (`whatsapp-bridge/`): `go mod verify`, `go vet`, `go test -race`, `go build -mod=readonly -o whatsapp-bridge.next .`
  - Local MCP (`whatsapp-mcp-server/`): `unittest discover -s tests`
  - Remote MCP (`remote/`): `pytest`
  - Routine (`routine/`, optional/private if maintained locally): `bash -n run.sh backfill.sh` + `preflight.py`
  - Receive-only scan: zero WhatsApp send/edit/delete/mark-read/reupload capabilities anywhere.

## Step 1 — Quiesce Services & Take Private Consistent Backups

```bash
set -euo pipefail
cd <REPO_ROOT>/whatsapp-bridge
umask 077
domain="gui/$(id -u)"
backup="$HOME/.local/share/whatsapp-backups/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$backup"

for label in local.whatsapp-bridge com.local.whatsapp-mcp-remote; do
  if launchctl print "$domain/$label" >/dev/null 2>&1; then
    launchctl bootout "$domain/$label"
  fi
done

# Confirm both LaunchAgents and worker processes have fully exited before touching DB files
for label in local.whatsapp-bridge com.local.whatsapp-mcp-remote; do
  if launchctl print "$domain/$label" >/dev/null 2>&1; then
    echo "ABORT: $label still loaded" >&2
    exit 1
  fi
done
if pgrep -f 'whatsapp-bridge/whatsapp-bridge|wa_remote\.app' >/dev/null 2>&1; then
  echo "ABORT: bridge or remote process still running" >&2
  exit 1
fi

sqlite3 -readonly store/messages.db ".backup '$backup/messages.db'"
sqlite3 -readonly store/whatsapp.db ".backup '$backup/whatsapp.db'"
cp -p whatsapp-bridge "$backup/whatsapp-bridge"

# Enforce explicit backup integrity & FK checks before proceeding
for bdb in "$backup/messages.db" "$backup/whatsapp.db"; do
  ic="$(sqlite3 -readonly "$bdb" 'PRAGMA integrity_check;')"
  fk="$(sqlite3 -readonly "$bdb" 'PRAGMA foreign_key_check;')"
  if [ "$ic" != "ok" ] || [ -n "$fk" ]; then
    echo "ABORT: backup verification failed for $bdb" >&2
    exit 1
  fi
done
```

## Step 2 — Rehearse & Execute Offline v3 Schema Migration

All rehearsal steps MUST exit 0 before migrating `store/messages.db`:

```bash
set -euo pipefail
cd <REPO_ROOT>/whatsapp-bridge

# 1. Rehearse migration against a disposable copy of the backup
cp "$backup/messages.db" "$backup/rehearsal.db"
./whatsapp-bridge.next --migrate-only --db "$backup/rehearsal.db"
./whatsapp-bridge.next --check --db "$backup/rehearsal.db" --blocklist blocklist.txt
rm -f "$backup/rehearsal.db" "$backup/rehearsal.db-wal" "$backup/rehearsal.db-shm"

# 2. Only after rehearsal succeeds: migrate the live store/messages.db offline and verify
./whatsapp-bridge.next --migrate-only --db store/messages.db
./whatsapp-bridge.next --check --db store/messages.db --blocklist blocklist.txt
```

## Step 3 — Refresh OpenAI Connector IP Feed & Scope Migration

```bash
REMOTE=<REPO_ROOT>/remote
PY="$REMOTE/.venv/bin/python"
cd "$REMOTE"

# Fetch & atomically install validated OpenAI ChatGPT connector IPv4 CIDRs into $STATE/openai-connectors.json
WA_REMOTE_CONFIG="$REMOTE/config.toml" "$PY" -m wa_remote.admin refresh-openai-ips

# Revoke legacy whatsapp.read grants & purge legacy clients before expanding remote scope to whatsapp.archive.read
WA_REMOTE_CONFIG="$REMOTE/config.toml" "$PY" -m wa_remote.admin revoke-all --purge-clients

# Issue separate per-provider static confidential clients (save credentials printed once!)
WA_REMOTE_CONFIG="$REMOTE/config.toml" "$PY" -m wa_remote.admin add-client --provider claude --name "claude.ai"
WA_REMOTE_CONFIG="$REMOTE/config.toml" "$PY" -m wa_remote.admin add-client --provider chatgpt --name "chatgpt"
```

## Step 4 — Install Binary, Refresh Codex Plugin Cache & Restart LaunchAgents

```bash
cd <REPO_ROOT>/whatsapp-bridge
mv whatsapp-bridge.next whatsapp-bridge
chmod 700 store
chmod 600 store/messages.db store/whatsapp.db

domain="gui/$(id -u)"
launchctl bootstrap "$domain" "$HOME/Library/LaunchAgents/local.whatsapp-bridge.plist"
launchctl bootstrap "$domain" "$HOME/Library/LaunchAgents/com.local.whatsapp-mcp-remote.plist"
```

Refresh the local Codex plugin cache (`~/.codex/plugins/cache/local-personal/whatsapp/`) to match `~/.codex/plugins/whatsapp` (`0.2.0`, targeting `local_main.py`) and restart Codex / Claude Desktop so they pick up all 11 local tools.

## Step 5 — Post-Rollout Aggregate Verification (Zero PII)

```bash
cd <REPO_ROOT>
whatsapp-mcp-server/.venv/bin/python -B scripts/verify_archive.py
# Optional (only if you maintain a private local routine/ runner outside this repo):
# whatsapp-mcp-server/.venv/bin/python -B routine/preflight.py
```

Verify LaunchAgents (`launchctl print gui/$(id -u)/local.whatsapp-bridge` and `com.local.whatsapp-mcp-remote`), loopback binding (`127.0.0.1:8765`), and OAuth discovery metadata (`authorization_response_iss_parameter_supported: true` + `whatsapp.archive.read`).

## Step 6 — Hosted Smoke Tests (AC-30)

1. Reconnect **Claude.ai** custom connector (`https://<public_host>/mcp`) with the new `claude` static client ID/secret and TOTP approval (confirming expanded archive consent disclosure).
2. Add **ChatGPT Web** custom MCP connector (`https://<public_host>/mcp`) with OAuth using the `chatgpt` static client ID/secret and TOTP approval.
3. In both hosted clients, verify:
   - 11 tools listed (read-only).
   - Direct messages and deleted/edited revision history accessible (respecting `blocklist.txt`).
   - Photo retrieval (`get_media(..., output="image")`) and document text retrieval (`get_media(..., output="document")`) succeed with zero local path leakage.

## Rollback

- Stop both LaunchAgents (`launchctl bootout`).
- Preserve the post-migration `messages.db` and `store/media/` (prefer forward repair of the additive schema; never discard newly captured messages unnecessarily, and **never** casually roll back `whatsapp.db` because Signal/Noise cryptographic ratchet state may have advanced).
- Restore the previous `whatsapp-bridge` binary from `$backup/whatsapp-bridge` if needed, or trigger the remote kill switch (`remote/scripts/killswitch.sh`) if any remote anomaly is observed.

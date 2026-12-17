#!/bin/bash
# Ensure Tailscale and the remote WhatsApp MCP Funnel stay up after login/restarts.
# Respects the kill switch ($STATE/DISABLED): never re-enables Funnel if DISABLED exists.
set -u

TS="/usr/local/bin/tailscale"
[ -x "$TS" ] || TS="/Applications/Tailscale.app/Contents/MacOS/Tailscale"
STATE="${WA_STATE_DIR:-$HOME/Library/Application Support/whatsapp-mcp-remote}"
PORT="${WA_PORT:-8765}"

log() {
  printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

backend_state() {
  "$TS" status --json 2>/dev/null | sed -n 's/.*"BackendState": *"\([^"]*\)".*/\1/p' | head -n1
}

# Start Tailscale GUI/helper silently so the network extension is available.
if ! pgrep -x Tailscale >/dev/null 2>&1; then
  log "starting Tailscale.app"
  open -gj -a /Applications/Tailscale.app || true
fi

# Wait up to 60s for the Tailscale daemon/extension to respond.
state=""
for _ in $(seq 1 30); do
  state="$(backend_state)"
  if [ -n "$state" ]; then
    break
  fi
  sleep 2
done

if [ -z "$state" ]; then
  log "error: tailscale daemon did not respond within 60s"
  exit 1
fi

log "initial BackendState=$state"

if [ "$state" = "NeedsLogin" ] || [ "$state" = "NeedsMachineAuth" ]; then
  log "error: Tailscale requires interactive auth ($state)"
  exit 1
fi

if [ "$state" != "Running" ]; then
  log "running tailscale up"
  "$TS" up || log "warning: tailscale up exited $?"
  for _ in $(seq 1 15); do
    state="$(backend_state)"
    [ "$state" = "Running" ] && break
    sleep 2
  done
  log "post-up BackendState=$state"
fi

if [ -f "$STATE/DISABLED" ]; then
  log "kill file $STATE/DISABLED present; leaving Funnel untouched"
  exit 0
fi

if ! "$TS" funnel status 2>/dev/null | grep -q "127.0.0.1:${PORT}"; then
  log "enabling Funnel for http://127.0.0.1:${PORT}"
  "$TS" funnel --bg --https=443 "http://127.0.0.1:${PORT}" || {
    log "error: tailscale funnel failed"
    exit 1
  }
fi

log "ok: Tailscale Running and Funnel active for 127.0.0.1:${PORT}"

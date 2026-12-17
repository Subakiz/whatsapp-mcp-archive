#!/bin/bash
# Kill switch for the remote WhatsApp MCP server. Idempotent; every step runs even if an earlier one fails.
# Order: block (DISABLED file: 503 at once, no restart), cut exposure (Funnel off, bounded), stop service,
# revoke all tokens (with a direct sqlite fallback), audit, report.
# Optional args are passed to "admin revoke-all" (for example --purge-clients).
# Test hooks: WA_STATE_DIR (state dir), KILLSWITCH_PYTHON (python used for admin), KILLSWITCH_FUNNEL_TIMEOUT (seconds).
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STATE="${WA_STATE_DIR:-$HOME/Library/Application Support/whatsapp-mcp-remote}"
STATE="${STATE/#\~/$HOME}"
LABEL="${WA_LAUNCHD_LABEL:-com.local.whatsapp-mcp-remote}"
if [ -z "${WA_LAUNCHD_LABEL:-}" ]; then
  for _p in "$HOME/Library/LaunchAgents/"*whatsapp-mcp-remote.plist; do
    if [ -f "$_p" ]; then
      LABEL="$(basename "$_p" .plist)"
      break
    fi
  done
fi
PY="${KILLSWITCH_PYTHON:-$ROOT/.venv/bin/python}"
TS="$(command -v tailscale || echo /Applications/Tailscale.app/Contents/MacOS/Tailscale)"
FUNNEL_TIMEOUT="${KILLSWITCH_FUNNEL_TIMEOUT:-15}"
UIDN="$(id -u)"
umask 077
fail=0

echo "== 1. kill file (first: the server answers 503 from now on)"
mkdir -p "$STATE" && chmod 700 "$STATE" && touch "$STATE/DISABLED" && chmod 600 "$STATE/DISABLED"
if [ -f "$STATE/DISABLED" ]; then echo "DISABLED present"; else echo "DISABLED MISSING"; fail=1; fi

echo "== 2. funnel off (bounded to ${FUNNEL_TIMEOUT}s)"
"$TS" funnel --https=443 off &
pid=$!
n=0
while kill -0 "$pid" 2>/dev/null && [ "$n" -lt $((FUNNEL_TIMEOUT * 5)) ]; do sleep 0.2; n=$((n + 1)); done
if kill -0 "$pid" 2>/dev/null; then
  kill "$pid" 2>/dev/null; sleep 1; kill -9 "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  rc=124; echo "funnel off TIMED OUT after ${FUNNEL_TIMEOUT}s"
else
  wait "$pid"; rc=$?
fi
echo "funnel off rc=$rc"; [ "$rc" -eq 0 ] || fail=1

echo "== 3. stop service"
launchctl bootout "gui/$UIDN/$LABEL"; rc=$?
echo "bootout rc=$rc (non-zero is normal when not loaded)"

echo "== 4. revoke all tokens"
(cd "$ROOT" && WA_STATE_DIR="$STATE" "$PY" -m wa_remote.admin revoke-all "$@"); rc=$?
echo "revoke-all rc=$rc"
if [ "$rc" -ne 0 ]; then
  echo "revoke-all failed (config or python problem); falling back to direct sqlite"
  if [ -f "$STATE/auth.db" ] && command -v sqlite3 >/dev/null; then
    sqlite3 -cmd ".timeout 5000" "$STATE/auth.db" "update tokens set status='revoked'; update families set revoked_at=strftime('%s','now'), revoke_reason='killswitch' where revoked_at is null; delete from pending; delete from codes; insert into settings(key,value) values('dcr_open_until','0') on conflict(key) do update set value='0';"
    rc=$?
    echo "sqlite fallback rc=$rc"
  fi
  [ "$rc" -eq 0 ] || fail=1
fi

echo "== 5. audit and final state"
printf '{"ts":"%s","event":"kill_switch"}\n' "$(date -u +%Y-%m-%dT%H:%M:%S.000+00:00)" >> "$STATE/audit.log" \
  && chmod 600 "$STATE/audit.log"
timeout_run() { "$@" & local p=$! n=0; while kill -0 "$p" 2>/dev/null && [ "$n" -lt $((FUNNEL_TIMEOUT * 5)) ]; do sleep 0.2; n=$((n + 1)); done
  if kill -0 "$p" 2>/dev/null; then kill "$p" 2>/dev/null; sleep 1; kill -9 "$p" 2>/dev/null; wait "$p" 2>/dev/null; echo "(timed out after ${FUNNEL_TIMEOUT}s)"; else wait "$p"; fi; }
timeout_run "$TS" funnel status
launchctl print "gui/$UIDN/$LABEL" >/dev/null 2>&1; echo "launchctl print rc=$? (non-zero means not loaded)"
if [ -f "$STATE/auth.db" ] && command -v sqlite3 >/dev/null; then
  echo "active tokens: $(sqlite3 -cmd ".timeout 5000" "$STATE/auth.db" "select count(*) from tokens where status='active'" 2>&1)"
else
  echo "active tokens: n/a"
fi
[ "$fail" -eq 0 ] && echo "KILL SWITCH OK" || echo "KILL SWITCH INCOMPLETE: see failures above"
exit "$fail"
